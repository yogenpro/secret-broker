package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

const maxLocalAPIBodyBytes = 1 << 20 // 1 MiB

// ErrPeerNotFound indicates Tailscale LocalAPI returned 404 for the given peer socket address.
var ErrPeerNotFound = errors.New("peer not found in tailscale whois")

// PeerIdentity holds the subset of Tailscale LocalAPI WhoIs fields enforced by the broker.
type PeerIdentity struct {
	StableID  string
	Name      string
	Tags      []string
	Addresses []netip.Addr
}

// WhoIsClient queries Tailscale's local daemon for peer identity and liveness.
type WhoIsClient interface {
	WhoIs(ctx context.Context, addr netip.AddrPort) (*PeerIdentity, error)
	Healthy(ctx context.Context) error
}

// LocalAPIWhoIsClient talks to tailscaled over its Unix domain socket.
type LocalAPIWhoIsClient struct {
	socketPath string
	client     *http.Client
}

// NewLocalAPIWhoIsClient creates a Unix-socket Tailscale LocalAPI client.
func NewLocalAPIWhoIsClient(socketPath string, timeout time.Duration) *LocalAPIWhoIsClient {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		DisableKeepAlives:     false,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	return &LocalAPIWhoIsClient{
		socketPath: socketPath,
		client: &http.Client{
			Transport: transport,
			Timeout:   timeout,
		},
	}
}

type localAPIWhoIsResponse struct {
	Node *struct {
		StableID  string   `json:"StableID"`
		Name      string   `json:"Name"`
		Tags      []string `json:"Tags"`
		Addresses []string `json:"Addresses"`
	} `json:"Node"`
}

type localAPIStatusResponse struct {
	BackendState string `json:"BackendState"`
}

// WhoIs resolves an active Tailscale peer ip:port to its verified Node identity.
func (c *LocalAPIWhoIsClient) WhoIs(ctx context.Context, addr netip.AddrPort) (*PeerIdentity, error) {
	u := "http://local-tailscaled.sock/localapi/v0/whois?addr=" + url.QueryEscape(addr.String())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("build whois request: %w", err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("whois request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxLocalAPIBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read whois response: %w", err)
	}
	if len(body) > maxLocalAPIBodyBytes {
		return nil, fmt.Errorf("whois response exceeds limit")
	}

	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrPeerNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("whois returned HTTP %d", resp.StatusCode)
	}

	var parsed localAPIWhoIsResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode whois response: %w", err)
	}
	if parsed.Node == nil || parsed.Node.StableID == "" {
		return nil, fmt.Errorf("whois response missing Node.StableID")
	}

	addrs := make([]netip.Addr, 0, len(parsed.Node.Addresses))
	for _, raw := range parsed.Node.Addresses {
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			addrs = append(addrs, pfx.Addr().Unmap())
		} else if ip, err := netip.ParseAddr(raw); err == nil {
			addrs = append(addrs, ip.Unmap())
		}
	}

	return &PeerIdentity{
		StableID:  parsed.Node.StableID,
		Name:      parsed.Node.Name,
		Tags:      parsed.Node.Tags,
		Addresses: addrs,
	}, nil
}

// Healthy verifies that tailscaled answers on the LocalAPI socket and reports
// BackendState == "Running".
func (c *LocalAPIWhoIsClient) Healthy(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock/localapi/v0/status", nil)
	if err != nil {
		return fmt.Errorf("build status request: %w", err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("tailscale status failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxLocalAPIBodyBytes+1))
	if err != nil {
		return fmt.Errorf("read status response: %w", err)
	}
	if len(body) > maxLocalAPIBodyBytes {
		return fmt.Errorf("status response exceeds limit")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("tailscale status HTTP %d", resp.StatusCode)
	}

	var status localAPIStatusResponse
	if err := json.Unmarshal(body, &status); err != nil {
		return fmt.Errorf("decode status response: %w", err)
	}
	if status.BackendState != "Running" {
		return fmt.Errorf("tailscale backend state is %q", status.BackendState)
	}
	return nil
}
