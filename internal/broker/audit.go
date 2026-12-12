package broker

import (
	"encoding/json"
	"io"
	"strings"
	"sync"
	"time"
)

// AuditLogger writes single-line structured JSON metadata records.
// It deliberately accepts only bounded metadata fields — never secret values,
// secret lengths, or raw OCIDs.
type AuditLogger struct {
	mu  sync.Mutex
	w   io.Writer
	now func() time.Time
}

// NewAuditLogger creates a structured JSON audit logger writing to w.
func NewAuditLogger(w io.Writer) *AuditLogger {
	return &AuditLogger{
		w:   w,
		now: func() time.Time { return time.Now().UTC() },
	}
}

// StartupEvent records broker startup metadata.
type StartupEvent struct {
	TS         string `json:"ts"`
	Event      string `json:"event"`
	ListenAddr string `json:"listen_addr"`
	HostCount  int    `json:"host_count"`
}

// HeartbeatEvent records periodic broker and Tailscale LocalAPI liveness.
type HeartbeatEvent struct {
	TS               string `json:"ts"`
	Event            string `json:"event"`
	OK               bool   `json:"ok"`
	TailscaleWhoIsOK bool   `json:"tailscale_whois_ok"`
}

// AccessEvent records one POST /v1/secret decision with metadata only.
type AccessEvent struct {
	TS         string `json:"ts"`
	Event      string `json:"event"`
	Host       string `json:"host"`
	StableID   string `json:"stable_id"`
	RemoteIP   string `json:"remote_ip"`
	SecretName string `json:"secret_name"`
	Decision   string `json:"decision"` // "allow", "deny", or "error"
	Reason     string `json:"reason"`
	Status     int    `json:"status"`
	LatencyMS  int64  `json:"latency_ms"`
}

// LogStartup emits a startup event.
func (l *AuditLogger) LogStartup(listenAddr string, hostCount int) {
	l.emit(StartupEvent{
		TS:         l.now().UTC().Format(time.RFC3339),
		Event:      "startup",
		ListenAddr: sanitizeAuditField(listenAddr),
		HostCount:  hostCount,
	})
}

// LogHeartbeat emits a liveness heartbeat event.
func (l *AuditLogger) LogHeartbeat(whoisOK bool) {
	l.emit(HeartbeatEvent{
		TS:               l.now().UTC().Format(time.RFC3339),
		Event:            "heartbeat",
		OK:               whoisOK,
		TailscaleWhoIsOK: whoisOK,
	})
}

// LogAccess emits one secret access audit line.
func (l *AuditLogger) LogAccess(ev AccessEvent) {
	ev.TS = l.now().UTC().Format(time.RFC3339)
	ev.Event = "secret_access"
	ev.Host = sanitizeAuditField(ev.Host)
	ev.StableID = sanitizeAuditField(ev.StableID)
	ev.RemoteIP = sanitizeAuditField(ev.RemoteIP)
	ev.SecretName = sanitizeAuditField(ev.SecretName)
	ev.Decision = sanitizeAuditField(ev.Decision)
	ev.Reason = sanitizeAuditField(ev.Reason)
	if ev.LatencyMS < 0 {
		ev.LatencyMS = 0
	}
	l.emit(ev)
}

func (l *AuditLogger) emit(v any) {
	if l == nil || l.w == nil {
		return
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = io.WriteString(l.w, buf.String())
}

func sanitizeAuditField(s string) string {
	const maxLen = 128
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
