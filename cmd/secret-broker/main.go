package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/yogenpro/secret-broker/internal/broker"
)

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envDurationOrDefault(key string, fallback time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}

func main() {
	var (
		listenAddr        = flag.String("listen", envOrDefault("SECRET_BROKER_LISTEN", ""), "Tailscale IP:port to bind (required; refuses 0.0.0.0/::/public)")
		allowlistPath     = flag.String("allowlist", envOrDefault("SECRET_BROKER_ALLOWLIST", "/etc/secret-broker/allowlist.json"), "Path to read-only allowlist JSON")
		tailscaleSock     = flag.String("tailscale-sock", envOrDefault("SECRET_BROKER_TAILSCALE_SOCK", "/run/tailscale/tailscaled.sock"), "Path to tailscaled Unix socket")
		ociRegion         = flag.String("oci-region", envOrDefault("SECRET_BROKER_OCI_REGION", ""), "Optional OCI region override (defaults to IMDS)")
		heartbeatInterval = flag.Duration("heartbeat-interval", envDurationOrDefault("SECRET_BROKER_HEARTBEAT_INTERVAL", 60*time.Second), "Periodic liveness heartbeat interval (0 disables)")
		whoisTimeout      = flag.Duration("whois-timeout", envDurationOrDefault("SECRET_BROKER_WHOIS_TIMEOUT", 3*time.Second), "Timeout for Tailscale LocalAPI calls")
		ociTimeout        = flag.Duration("oci-timeout", envDurationOrDefault("SECRET_BROKER_OCI_TIMEOUT", 10*time.Second), "Timeout for OCI Vault GetSecretBundle calls")
	)
	flag.Parse()

	if *listenAddr == "" {
		fmt.Fprintln(os.Stderr, "error: --listen (or SECRET_BROKER_LISTEN) is required")
		os.Exit(2)
	}

	ap, err := broker.ValidateListenAddr(*listenAddr, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	allowlist, err := broker.LoadAllowlist(*allowlistPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	whoisClient := broker.NewLocalAPIWhoIsClient(*tailscaleSock, *whoisTimeout)
	ociStore, err := broker.NewOCISecretStore(*ociRegion, *ociTimeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	audit := broker.NewAuditLogger(os.Stdout)
	srv, err := broker.NewServer(broker.Options{
		Allowlist:    allowlist,
		WhoIs:        whoisClient,
		Store:        ociStore,
		Audit:        audit,
		WhoIsTimeout: *whoisTimeout,
		OCITimeout:   *ociTimeout,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	ln, err := net.Listen("tcp", ap.String())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: listen %s: %v\n", ap.String(), err)
		os.Exit(1)
	}

	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	audit.LogStartup(ap.String(), len(allowlist.Hosts))

	emitHeartbeat := func() {
		hctx, cancel := context.WithTimeout(ctx, *whoisTimeout)
		defer cancel()
		audit.LogHeartbeat(whoisClient.Healthy(hctx) == nil)
	}
	emitHeartbeat()

	if *heartbeatInterval > 0 {
		go func() {
			ticker := time.NewTicker(*heartbeatInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					emitHeartbeat()
				}
			}
		}()
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: server failed: %v\n", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}
}
