package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testPilotStableID = "nTESTPILOT0001"
	testPilotIP       = "100.64.10.20"
	testOtherStableID = "nTESTOTHER0002"
	testOtherIP       = "100.64.10.21"
	testSecretOCID    = "ocid1.vaultsecret.oc1.us-sanjose-1.testpilotsecret0001"
	testSecretValue   = "SUPER-SENSITIVE-TEST-SECRET-VALUE-DO-NOT-LOG"
)

type fakeWhoIs struct {
	mu       sync.Mutex
	peers    map[string]*PeerIdentity
	err      error
	health   error
	calls    int
	lastAddr netip.AddrPort
}

func (f *fakeWhoIs) WhoIs(_ context.Context, addr netip.AddrPort) (*PeerIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastAddr = addr
	if f.err != nil {
		return nil, f.err
	}
	if p, ok := f.peers[addr.String()]; ok {
		return p, nil
	}
	return nil, ErrPeerNotFound
}

func (f *fakeWhoIs) Healthy(_ context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.health
}

type fakeStore struct {
	mu      sync.Mutex
	secrets map[string]*SecretValue
	err     error
	calls   int
}

func (f *fakeStore) GetSecret(_ context.Context, ocid string) (*SecretValue, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if v, ok := f.secrets[ocid]; ok {
		if IsPlaceholderValue(v.Value) {
			return nil, ErrPlaceholderSecret
		}
		return v, nil
	}
	return nil, errors.New("oci secret not found")
}

func testAllowlist(t *testing.T) *Allowlist {
	t.Helper()
	raw := fmt.Sprintf(`{
		"version": 1,
		"required_tag": "tag:server",
		"hosts": {
			%q: {
				"host": "pilot-host",
				"tailscale_ip": %q,
				"allowed_secrets": {
					"smoke-test": %q
				}
			}
		}
	}`, testPilotStableID, testPilotIP, testSecretOCID)
	al, err := ParseAllowlist(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}
	return al
}

func newTestHarness(t *testing.T) (*Server, *fakeWhoIs, *fakeStore, *bytes.Buffer) {
	t.Helper()
	al := testAllowlist(t)
	whois := &fakeWhoIs{
		peers: map[string]*PeerIdentity{
			testPilotIP + ":44321": {
				StableID:  testPilotStableID,
				Name:      "pilot-host.example.ts.net.",
				Tags:      []string{"tag:server"},
				Addresses: []netip.Addr{netip.MustParseAddr(testPilotIP)},
			},
		},
	}
	store := &fakeStore{
		secrets: map[string]*SecretValue{
			testSecretOCID: {Value: testSecretValue, VersionNumber: 2},
		},
	}
	var auditBuf bytes.Buffer
	audit := NewAuditLogger(&auditBuf)
	srv, err := NewServer(Options{
		Allowlist: al,
		WhoIs:     whois,
		Store:     store,
		Audit:     audit,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, whois, store, &auditBuf
}

func parseLastAudit(t *testing.T, buf *bytes.Buffer) AccessEvent {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) == 0 || lines[len(lines)-1] == "" {
		t.Fatalf("expected audit log line, got empty buffer")
	}
	var ev AccessEvent
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &ev); err != nil {
		t.Fatalf("unmarshal audit log %q: %v", lines[len(lines)-1], err)
	}
	return ev
}

func doSecretReq(h http.Handler, remoteAddr, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/secret", strings.NewReader(body))
	req.RemoteAddr = remoteAddr
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestValidateListenAddr(t *testing.T) {
	valid := []struct {
		addr          string
		allowLoopback bool
	}{
		{"100.64.0.10:8796", false},
		{"100.100.10.20:8796", false},
		{"[fd7a:115c:a1e0::1]:8796", false},
		{"127.0.0.1:8796", true},
		{"[::1]:8796", true},
	}
	for _, tc := range valid {
		if _, err := ValidateListenAddr(tc.addr, tc.allowLoopback); err != nil {
			t.Errorf("ValidateListenAddr(%q, %v) unexpected error: %v", tc.addr, tc.allowLoopback, err)
		}
	}

	invalid := []struct {
		addr          string
		allowLoopback bool
	}{
		{"", false},
		{"0.0.0.0:8796", false},
		{"0.0.0.0:8796", true},
		{"[::]:8796", false},
		{"[::]:8796", true},
		{"127.0.0.1:8796", false},
		{"192.168.1.10:8796", false},
		{"10.0.0.5:8796", false},
		{"8.8.8.8:8796", false},
		{"100.64.0.10:0", false},
		{"localhost:8796", true},
	}
	for _, tc := range invalid {
		if _, err := ValidateListenAddr(tc.addr, tc.allowLoopback); err == nil {
			t.Errorf("ValidateListenAddr(%q, %v) expected error, got nil", tc.addr, tc.allowLoopback)
		}
	}
}

func TestParseAllowlistValidation(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"wrong version", `{"version":2,"required_tag":"tag:server","hosts":{"nABCD":{"host":"h1","tailscale_ip":"100.64.0.1","allowed_secrets":{}}}}`},
		{"unknown field", `{"version":1,"required_tag":"tag:server","extra":true,"hosts":{"nABCD":{"host":"h1","tailscale_ip":"100.64.0.1","allowed_secrets":{}}}}`},
		{"trailing data", `{"version":1,"required_tag":"tag:server","hosts":{"nABCD":{"host":"h1","tailscale_ip":"100.64.0.1","allowed_secrets":{}}}} {}`},
		{"empty hosts", `{"version":1,"required_tag":"tag:server","hosts":{}}`},
		{"invalid tag", `{"version":1,"required_tag":"server","hosts":{"nABCD":{"host":"h1","tailscale_ip":"100.64.0.1","allowed_secrets":{}}}}`},
		{"non-tailscale ip", `{"version":1,"required_tag":"tag:server","hosts":{"nABCD":{"host":"h1","tailscale_ip":"192.168.1.1","allowed_secrets":{}}}}`},
		{"duplicate host", `{"version":1,"required_tag":"tag:server","hosts":{"nABCD":{"host":"h1","tailscale_ip":"100.64.0.1","allowed_secrets":{}},"nEFGH":{"host":"h1","tailscale_ip":"100.64.0.2","allowed_secrets":{}}}}`},
		{"duplicate ip", `{"version":1,"required_tag":"tag:server","hosts":{"nABCD":{"host":"h1","tailscale_ip":"100.64.0.1","allowed_secrets":{}},"nEFGH":{"host":"h2","tailscale_ip":"100.64.0.1","allowed_secrets":{}}}}`},
		{"bad secret name", `{"version":1,"required_tag":"tag:server","hosts":{"nABCD":{"host":"h1","tailscale_ip":"100.64.0.1","allowed_secrets":{"../bad":"ocid1.vaultsecret.oc1.us-sanjose-1.aaa"}}}}`},
		{"bad ocid", `{"version":1,"required_tag":"tag:server","hosts":{"nABCD":{"host":"h1","tailscale_ip":"100.64.0.1","allowed_secrets":{"good":"not-an-ocid"}}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAllowlist(strings.NewReader(tc.raw)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestHealthz(t *testing.T) {
	srv, whois, _, _ := newTestHarness(t)
	h := srv.Handler()

	// Healthy GET
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing Cache-Control: no-store")
	}
	var body map[string]bool
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode healthz: %v", err)
	}
	if !body["ok"] || !body["tailscale_whois_ok"] {
		t.Fatalf("unexpected healthz body: %+v", body)
	}

	// Healthy HEAD
	req = httptest.NewRequest(http.MethodHead, "/healthz", nil)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || rr.Body.Len() != 0 {
		t.Fatalf("expected 200 empty body on HEAD, got %d (%d bytes)", rr.Code, rr.Body.Len())
	}

	// Method not allowed
	req = httptest.NewRequest(http.MethodPost, "/healthz", nil)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rr.Code)
	}

	// Unhealthy tailscaled -> 503
	whois.health = errors.New("socket unreachable")
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rr.Code)
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode unhealthy healthz: %v", err)
	}
	if body["ok"] || body["tailscale_whois_ok"] {
		t.Fatalf("expected ok=false on 503, got %+v", body)
	}
}

func TestSecretAuthorizedSuccessAndZeroLeakAudit(t *testing.T) {
	srv, _, store, auditBuf := newTestHarness(t)
	h := srv.Handler()

	rr := doSecretReq(h, testPilotIP+":44321", `{"name":"smoke-test"}`, map[string]string{
		"Content-Type":               "application/json; charset=utf-8",
		"Sec-X-Tailscale-No-Browsers": "1",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("Cache-Control") != "no-store" || rr.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("missing no-store headers: %v", rr.Header())
	}
	if rr.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: nosniff")
	}

	var resp secretResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Name != "smoke-test" || resp.Value != testSecretValue || resp.Version != 2 {
		t.Fatalf("unexpected secret response: %+v", resp)
	}
	if store.calls != 1 {
		t.Fatalf("expected 1 store call, got %d", store.calls)
	}

	rawAudit := auditBuf.String()
	if strings.Contains(rawAudit, testSecretValue) {
		t.Fatalf("audit log leaked secret plaintext!")
	}
	if strings.Contains(rawAudit, testSecretOCID) {
		t.Fatalf("audit log leaked raw secret OCID!")
	}

	ev := parseLastAudit(t, auditBuf)
	if ev.Event != "secret_access" || ev.Decision != "allow" || ev.Reason != "ok" ||
		ev.Host != "pilot-host" || ev.StableID != testPilotStableID ||
		ev.RemoteIP != testPilotIP || ev.SecretName != "smoke-test" || ev.Status != 200 {
		t.Fatalf("unexpected audit event: %+v", ev)
	}
}

func TestSecretSecurityBoundaries(t *testing.T) {
	defaultHeaders := map[string]string{
		"Content-Type":               "application/json",
		"Sec-X-Tailscale-No-Browsers": "1",
	}

	t.Run("missing csrf header", func(t *testing.T) {
		srv, whois, store, auditBuf := newTestHarness(t)
		rr := doSecretReq(srv.Handler(), testPilotIP+":44321", `{"name":"smoke-test"}`, map[string]string{
			"Content-Type": "application/json",
		})
		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rr.Code)
		}
		if whois.calls != 0 || store.calls != 0 {
			t.Fatalf("expected zero whois/store calls without CSRF header")
		}
		if ev := parseLastAudit(t, auditBuf); ev.Decision != "deny" || ev.Reason != "missing_csrf_header" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("wrong csrf header", func(t *testing.T) {
		srv, _, store, auditBuf := newTestHarness(t)
		rr := doSecretReq(srv.Handler(), testPilotIP+":44321", `{"name":"smoke-test"}`, map[string]string{
			"Content-Type":               "application/json",
			"Sec-X-Tailscale-No-Browsers": "0",
		})
		if rr.Code != http.StatusForbidden || store.calls != 0 {
			t.Fatalf("expected 403 with 0 store calls, got %d", rr.Code)
		}
		if ev := parseLastAudit(t, auditBuf); ev.Reason != "missing_csrf_header" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("wrong content type", func(t *testing.T) {
		srv, _, store, auditBuf := newTestHarness(t)
		rr := doSecretReq(srv.Handler(), testPilotIP+":44321", `{"name":"smoke-test"}`, map[string]string{
			"Content-Type":               "text/plain",
			"Sec-X-Tailscale-No-Browsers": "1",
		})
		if rr.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("expected 400, got %d", rr.Code)
		}
		if ev := parseLastAudit(t, auditBuf); ev.Reason != "invalid_content_type" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("oversized body", func(t *testing.T) {
		srv, _, store, auditBuf := newTestHarness(t)
		big := `{"name":"` + strings.Repeat("a", 5000) + `"}`
		rr := doSecretReq(srv.Handler(), testPilotIP+":44321", big, defaultHeaders)
		if rr.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("expected 400, got %d", rr.Code)
		}
		if ev := parseLastAudit(t, auditBuf); ev.Reason != "invalid_request" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("unknown json field", func(t *testing.T) {
		srv, _, store, auditBuf := newTestHarness(t)
		rr := doSecretReq(srv.Handler(), testPilotIP+":44321", `{"name":"smoke-test","ocid":"x"}`, defaultHeaders)
		if rr.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("expected 400, got %d", rr.Code)
		}
		if ev := parseLastAudit(t, auditBuf); ev.Reason != "invalid_request" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("invalid secret name", func(t *testing.T) {
		srv, _, store, auditBuf := newTestHarness(t)
		rr := doSecretReq(srv.Handler(), testPilotIP+":44321", `{"name":"../recovery"}`, defaultHeaders)
		if rr.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("expected 400, got %d", rr.Code)
		}
		if ev := parseLastAudit(t, auditBuf); ev.Reason != "invalid_secret_name" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("whois peer not found", func(t *testing.T) {
		srv, _, store, auditBuf := newTestHarness(t)
		rr := doSecretReq(srv.Handler(), testOtherIP+":55555", `{"name":"smoke-test"}`, defaultHeaders)
		if rr.Code != http.StatusForbidden || store.calls != 0 {
			t.Fatalf("expected 403, got %d", rr.Code)
		}
		if ev := parseLastAudit(t, auditBuf); ev.Reason != "whois_no_match" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("whois socket error fails closed", func(t *testing.T) {
		srv, whois, store, auditBuf := newTestHarness(t)
		whois.err = errors.New("dial unix failed")
		rr := doSecretReq(srv.Handler(), testPilotIP+":44321", `{"name":"smoke-test"}`, defaultHeaders)
		if rr.Code != http.StatusServiceUnavailable || store.calls != 0 {
			t.Fatalf("expected 503, got %d", rr.Code)
		}
		if ev := parseLastAudit(t, auditBuf); ev.Decision != "error" || ev.Reason != "whois_error" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("unknown stable_id", func(t *testing.T) {
		srv, whois, store, auditBuf := newTestHarness(t)
		whois.peers[testOtherIP+":44321"] = &PeerIdentity{
			StableID:  testOtherStableID,
			Tags:      []string{"tag:server"},
			Addresses: []netip.Addr{netip.MustParseAddr(testOtherIP)},
		}
		rr := doSecretReq(srv.Handler(), testOtherIP+":44321", `{"name":"smoke-test"}`, defaultHeaders)
		if rr.Code != http.StatusForbidden || store.calls != 0 {
			t.Fatalf("expected 403, got %d", rr.Code)
		}
		if ev := parseLastAudit(t, auditBuf); ev.Reason != "unknown_stable_id" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("spoofed peer IP with valid stable_id", func(t *testing.T) {
		srv, whois, store, auditBuf := newTestHarness(t)
		whois.peers[testOtherIP+":44321"] = &PeerIdentity{
			StableID:  testPilotStableID,
			Tags:      []string{"tag:server"},
			Addresses: []netip.Addr{netip.MustParseAddr(testOtherIP)},
		}
		rr := doSecretReq(srv.Handler(), testOtherIP+":44321", `{"name":"smoke-test"}`, defaultHeaders)
		if rr.Code != http.StatusForbidden || store.calls != 0 {
			t.Fatalf("expected 403, got %d", rr.Code)
		}
		if ev := parseLastAudit(t, auditBuf); ev.Reason != "ip_mismatch" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("whois addresses missing pinned IP", func(t *testing.T) {
		srv, whois, store, auditBuf := newTestHarness(t)
		whois.peers[testPilotIP+":44321"] = &PeerIdentity{
			StableID:  testPilotStableID,
			Tags:      []string{"tag:server"},
			Addresses: []netip.Addr{netip.MustParseAddr(testOtherIP)},
		}
		rr := doSecretReq(srv.Handler(), testPilotIP+":44321", `{"name":"smoke-test"}`, defaultHeaders)
		if rr.Code != http.StatusForbidden || store.calls != 0 {
			t.Fatalf("expected 403, got %d", rr.Code)
		}
		if ev := parseLastAudit(t, auditBuf); ev.Reason != "ip_mismatch" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("untagged user device rejected", func(t *testing.T) {
		srv, whois, store, auditBuf := newTestHarness(t)
		whois.peers[testPilotIP+":44321"].Tags = nil
		rr := doSecretReq(srv.Handler(), testPilotIP+":44321", `{"name":"smoke-test"}`, defaultHeaders)
		if rr.Code != http.StatusForbidden || store.calls != 0 {
			t.Fatalf("expected 403, got %d", rr.Code)
		}
		if ev := parseLastAudit(t, auditBuf); ev.Reason != "missing_required_tag" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("unauthorized secret name rejected generically", func(t *testing.T) {
		srv, _, store, auditBuf := newTestHarness(t)
		rr := doSecretReq(srv.Handler(), testPilotIP+":44321", `{"name":"home-assistant-restic-password-pi1"}`, defaultHeaders)
		if rr.Code != http.StatusForbidden || store.calls != 0 {
			t.Fatalf("expected 403, got %d", rr.Code)
		}
		if strings.TrimSpace(rr.Body.String()) != `{"error":"forbidden"}` {
			t.Fatalf("denial body should be generic forbidden, got %s", rr.Body.String())
		}
		if ev := parseLastAudit(t, auditBuf); ev.Reason != "secret_not_allowed" || ev.Host != "pilot-host" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("placeholder secret refused", func(t *testing.T) {
		srv, _, store, auditBuf := newTestHarness(t)
		store.secrets[testSecretOCID] = &SecretValue{
			Value:         "PLACEHOLDER — value set out of band, see oci/README.md",
			VersionNumber: 1,
		}
		rr := doSecretReq(srv.Handler(), testPilotIP+":44321", `{"name":"smoke-test"}`, defaultHeaders)
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 for placeholder secret, got %d", rr.Code)
		}
		if strings.Contains(rr.Body.String(), "PLACEHOLDER") {
			t.Fatalf("placeholder content leaked in error body")
		}
		if ev := parseLastAudit(t, auditBuf); ev.Decision != "error" || ev.Reason != "placeholder_secret" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("oci fetch error returns generic 502", func(t *testing.T) {
		srv, _, store, auditBuf := newTestHarness(t)
		store.err = errors.New("sensitive upstream detail: " + testSecretValue)
		rr := doSecretReq(srv.Handler(), testPilotIP+":44321", `{"name":"smoke-test"}`, defaultHeaders)
		if rr.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d", rr.Code)
		}
		if strings.Contains(rr.Body.String(), testSecretValue) || strings.Contains(auditBuf.String(), testSecretValue) {
			t.Fatalf("upstream error text leaked secret bytes")
		}
		if ev := parseLastAudit(t, auditBuf); ev.Decision != "error" || ev.Reason != "oci_fetch_failed" {
			t.Fatalf("unexpected audit: %+v", ev)
		}
	})

	t.Run("read-only api rejects other routes and methods", func(t *testing.T) {
		srv, _, _, _ := newTestHarness(t)
		h := srv.Handler()
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/secret", nil))
		if rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 on GET /v1/secret, got %d", rr.Code)
		}
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/list", nil))
		if rr.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on /v1/list, got %d", rr.Code)
		}
	})
}

func TestLocalAPIWhoIsOverUnixSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "tailscaled.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	state := "Running"
	mux := http.NewServeMux()
	mux.HandleFunc("/localapi/v0/status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"BackendState": state})
	})
	mux.HandleFunc("/localapi/v0/whois", func(w http.ResponseWriter, r *http.Request) {
		addr := r.URL.Query().Get("addr")
		if addr != testPilotIP+":51234" {
			http.Error(w, "no match", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Node": map[string]any{
				"StableID":  testPilotStableID,
				"Name":      "pilot-host.example.ts.net.",
				"Tags":      []string{"tag:server"},
				"Addresses": []string{testPilotIP + "/32", "fd7a:115c:a1e0::1/128"},
			},
		})
	})
	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	client := NewLocalAPIWhoIsClient(sock, 2*time.Second)
	ctx := context.Background()

	if err := client.Healthy(ctx); err != nil {
		t.Fatalf("expected healthy, got %v", err)
	}

	peer, err := client.WhoIs(ctx, netip.MustParseAddrPort(testPilotIP+":51234"))
	if err != nil {
		t.Fatalf("WhoIs valid peer failed: %v", err)
	}
	if peer.StableID != testPilotStableID || len(peer.Addresses) != 2 || len(peer.Tags) != 1 || peer.Tags[0] != "tag:server" {
		t.Fatalf("unexpected peer identity: %+v", peer)
	}

	if _, err := client.WhoIs(ctx, netip.MustParseAddrPort(testOtherIP+":9999")); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("expected ErrPeerNotFound, got %v", err)
	}

	state = "Stopped"
	if err := client.Healthy(ctx); err == nil {
		t.Fatalf("expected error when BackendState=Stopped")
	}
}

func TestConcurrentRequestsRaceSafe(t *testing.T) {
	srv, _, _, auditBuf := newTestHarness(t)
	h := srv.Handler()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rr := doSecretReq(h, testPilotIP+":44321", `{"name":"smoke-test"}`, map[string]string{
				"Content-Type":               "application/json",
				"Sec-X-Tailscale-No-Browsers": "1",
			})
			if rr.Code != http.StatusOK {
				t.Errorf("concurrent request got %d", rr.Code)
			}
		}()
	}
	wg.Wait()

	lines := strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
	if len(lines) != 20 {
		t.Fatalf("expected 20 audit lines, got %d", len(lines))
	}
}
