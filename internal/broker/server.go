package broker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"slices"
	"time"
)

const (
	csrfHeaderName     = "Sec-X-Tailscale-No-Browsers"
	csrfHeaderValue    = "1"
	maxSecretBodyBytes = 4096
)

// Options configures a broker HTTP server.
type Options struct {
	Allowlist    *Allowlist
	WhoIs        WhoIsClient
	Store        SecretStore
	Audit        *AuditLogger
	WhoIsTimeout time.Duration
	OCITimeout   time.Duration
}

// Server implements the strictly read-only Tailscale WhoIs -> OCI Vault secret broker.
type Server struct {
	allowlist    *Allowlist
	whois        WhoIsClient
	store        SecretStore
	audit        *AuditLogger
	whoisTimeout time.Duration
	ociTimeout   time.Duration
}

// NewServer constructs a validated broker Server.
func NewServer(opts Options) (*Server, error) {
	if opts.Allowlist == nil {
		return nil, errors.New("allowlist is required")
	}
	if opts.WhoIs == nil {
		return nil, errors.New("whois client is required")
	}
	if opts.Store == nil {
		return nil, errors.New("secret store is required")
	}
	whoisTimeout := opts.WhoIsTimeout
	if whoisTimeout <= 0 {
		whoisTimeout = 3 * time.Second
	}
	ociTimeout := opts.OCITimeout
	if ociTimeout <= 0 {
		ociTimeout = 10 * time.Second
	}
	return &Server{
		allowlist:    opts.Allowlist,
		whois:        opts.WhoIs,
		store:        opts.Store,
		audit:        opts.Audit,
		whoisTimeout: whoisTimeout,
		ociTimeout:   ociTimeout,
	}, nil
}

// Handler returns the HTTP handler exposing only GET /healthz and POST /v1/secret.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/v1/secret", s.handleSecret)
	mux.HandleFunc("/", s.handleNotFound)
	return mux
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	setSecurityHeaders(w)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleNotFound(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		setSecurityHeaders(w)
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "method_not_allowed"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.whoisTimeout)
	defer cancel()

	whoisOK := s.whois.Healthy(ctx) == nil
	status := http.StatusOK
	if !whoisOK {
		status = http.StatusServiceUnavailable
	}
	setSecurityHeaders(w)
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{
		"ok":                 whoisOK,
		"tailscale_whois_ok": whoisOK,
	})
}

type secretRequest struct {
	Name string `json:"name"`
}

type secretResponse struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Version int64  `json:"version"`
}

func (s *Server) handleSecret(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method != http.MethodPost {
		setSecurityHeaders(w)
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "method_not_allowed"})
		return
	}

	var (
		remoteAddrPort netip.AddrPort
		remoteIPStr    string
		remoteValid    bool
	)
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		unmapped := ap.Addr().Unmap()
		remoteAddrPort = netip.AddrPortFrom(unmapped, ap.Port())
		remoteIPStr = unmapped.String()
		remoteValid = true
	}

	logResult := func(host, stableID, secretName, decision, reason string, status int) {
		s.audit.LogAccess(AccessEvent{
			Host:       host,
			StableID:   stableID,
			RemoteIP:   remoteIPStr,
			SecretName: secretName,
			Decision:   decision,
			Reason:     reason,
			Status:     status,
			LatencyMS:  time.Since(start).Milliseconds(),
		})
	}

	// 1. CSRF header guard (browsers cannot forge Sec-* headers).
	if r.Header.Get(csrfHeaderName) != csrfHeaderValue {
		logResult("", "", "", "deny", "missing_csrf_header", http.StatusForbidden)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}

	// 2. Strict JSON content type and bounded request body.
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		logResult("", "", "", "deny", "invalid_content_type", http.StatusBadRequest)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}

	limited := http.MaxBytesReader(w, r.Body, maxSecretBodyBytes)
	defer limited.Close()

	var req secretRequest
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		logResult("", "", "", "deny", "invalid_request", http.StatusBadRequest)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		logResult("", "", "", "deny", "invalid_request", http.StatusBadRequest)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}
	if !ValidateSecretName(req.Name) {
		logResult("", "", "", "deny", "invalid_secret_name", http.StatusBadRequest)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}

	// 3. Require a valid TCP peer socket address.
	if !remoteValid {
		logResult("", "", req.Name, "deny", "invalid_remote_addr", http.StatusForbidden)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}

	// 4. Resolve peer identity via local Tailscale LocalAPI WhoIs (fail closed).
	whoisCtx, cancelWhoIs := context.WithTimeout(r.Context(), s.whoisTimeout)
	defer cancelWhoIs()

	peer, err := s.whois.WhoIs(whoisCtx, remoteAddrPort)
	if err != nil {
		if errors.Is(err, ErrPeerNotFound) {
			logResult("", "", req.Name, "deny", "whois_no_match", http.StatusForbidden)
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		logResult("", "", req.Name, "error", "whois_error", http.StatusServiceUnavailable)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable"})
		return
	}

	// 5. Four-factor allowlist enforcement:
	//    (a) Node.StableID in allowlist,
	//    (b) peer IP matches pinned tailscale_ip AND is present in WhoIs Node.Addresses,
	//    (c) required_tag (e.g. tag:server) present in WhoIs Node.Tags,
	//    (d) requested secret name present in host's allowed_secrets map.
	entry, ok := s.allowlist.Hosts[peer.StableID]
	if !ok {
		logResult("", peer.StableID, req.Name, "deny", "unknown_stable_id", http.StatusForbidden)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}

	if remoteAddrPort.Addr() != entry.parsedIP || !slices.Contains(peer.Addresses, entry.parsedIP) {
		logResult(entry.Host, peer.StableID, req.Name, "deny", "ip_mismatch", http.StatusForbidden)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}

	if !slices.Contains(peer.Tags, s.allowlist.RequiredTag) {
		logResult(entry.Host, peer.StableID, req.Name, "deny", "missing_required_tag", http.StatusForbidden)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}

	secretOCID, allowed := entry.AllowedSecrets[req.Name]
	if !allowed {
		logResult(entry.Host, peer.StableID, req.Name, "deny", "secret_not_allowed", http.StatusForbidden)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}

	// 6. Fetch live secret bundle directly from OCI Vault (zero local caching).
	ociCtx, cancelOCI := context.WithTimeout(r.Context(), s.ociTimeout)
	defer cancelOCI()

	val, err := s.store.GetSecret(ociCtx, secretOCID)
	if err != nil {
		if errors.Is(err, ErrPlaceholderSecret) {
			logResult(entry.Host, peer.StableID, req.Name, "error", "placeholder_secret", http.StatusServiceUnavailable)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable"})
			return
		}
		logResult(entry.Host, peer.StableID, req.Name, "error", "oci_fetch_failed", http.StatusBadGateway)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream_unavailable"})
		return
	}

	logResult(entry.Host, peer.StableID, req.Name, "allow", "ok", http.StatusOK)
	writeJSON(w, http.StatusOK, secretResponse{
		Name:    req.Name,
		Value:   val.Value,
		Version: val.VersionNumber,
	})
}
