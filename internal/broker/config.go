package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
)

const (
	maxAllowlistBytes = 1 << 20 // 1 MiB
	allowlistVersion  = 1
)

var (
	tailscaleCGNAT = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleULA   = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

	stableIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{4,128}$`)
	hostNameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	tagRe        = regexp.MustCompile(`^tag:[a-z0-9][a-z0-9-]{0,62}$`)
	secretNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	secretOCIDRe = regexp.MustCompile(`^ocid1\.vaultsecret\.[A-Za-z0-9._-]+$`)
)

// Allowlist maps Tailscale Node.StableID values to pinned host IPs and the
// explicit OCI Vault secret OCIDs that host is allowed to read.
type Allowlist struct {
	Version     int                  `json:"version"`
	RequiredTag string               `json:"required_tag"`
	Hosts       map[string]HostEntry `json:"hosts"`
}

// HostEntry describes one authorized fleet peer.
type HostEntry struct {
	Host           string            `json:"host"`
	TailscaleIP    string            `json:"tailscale_ip"`
	AllowedSecrets map[string]string `json:"allowed_secrets"`

	parsedIP netip.Addr
}

// IsTailscaleIP reports whether addr falls inside Tailscale's CGNAT (100.64.0.0/10)
// or Tailscale ULA IPv6 (fd7a:115c:a1e0::/48) address ranges.
func IsTailscaleIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return tailscaleCGNAT.Contains(addr) || tailscaleULA.Contains(addr)
}

// ValidateListenAddr verifies that addr is an explicit host:port bound strictly
// to a Tailscale IP (or loopback only when allowLoopback is true for tests).
// Unspecified addresses (0.0.0.0, ::), port 0, LAN IPs, and public IPs are always refused.
func ValidateListenAddr(addr string, allowLoopback bool) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("listen port must be non-zero")
	}
	ip := ap.Addr().Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return netip.AddrPort{}, fmt.Errorf("refusing unsafe listen IP %s", ip)
	}
	if IsTailscaleIP(ip) {
		return netip.AddrPortFrom(ip, ap.Port()), nil
	}
	if allowLoopback && ip.IsLoopback() {
		return netip.AddrPortFrom(ip, ap.Port()), nil
	}
	return netip.AddrPort{}, fmt.Errorf("listen IP %s must be a Tailscale address", ip)
}

// LoadAllowlist reads and strictly validates an allowlist JSON file.
func LoadAllowlist(path string) (*Allowlist, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open allowlist: %w", err)
	}
	defer f.Close()
	return ParseAllowlist(f)
}

// ParseAllowlist decodes and strictly validates an allowlist JSON document.
func ParseAllowlist(r io.Reader) (*Allowlist, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxAllowlistBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read allowlist: %w", err)
	}
	if len(raw) > maxAllowlistBytes {
		return nil, fmt.Errorf("allowlist exceeds %d bytes", maxAllowlistBytes)
	}

	var cfg Allowlist
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode allowlist: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("allowlist contains trailing data")
	}

	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (a *Allowlist) validate() error {
	if a.Version != allowlistVersion {
		return fmt.Errorf("unsupported allowlist version %d (want %d)", a.Version, allowlistVersion)
	}
	if !tagRe.MatchString(a.RequiredTag) {
		return fmt.Errorf("invalid required_tag %q", a.RequiredTag)
	}
	if len(a.Hosts) == 0 {
		return fmt.Errorf("allowlist hosts map must not be empty")
	}

	seenHosts := make(map[string]struct{}, len(a.Hosts))
	seenIPs := make(map[netip.Addr]struct{}, len(a.Hosts))

	for stableID, entry := range a.Hosts {
		if !stableIDRe.MatchString(stableID) {
			return fmt.Errorf("invalid stable_id %q", stableID)
		}
		if !hostNameRe.MatchString(entry.Host) {
			return fmt.Errorf("host %q for %s is invalid", entry.Host, stableID)
		}
		if _, dup := seenHosts[entry.Host]; dup {
			return fmt.Errorf("duplicate host name %q in allowlist", entry.Host)
		}
		seenHosts[entry.Host] = struct{}{}

		ip, err := netip.ParseAddr(entry.TailscaleIP)
		if err != nil {
			return fmt.Errorf("invalid tailscale_ip %q for %s: %w", entry.TailscaleIP, entry.Host, err)
		}
		ip = ip.Unmap()
		if !IsTailscaleIP(ip) {
			return fmt.Errorf("tailscale_ip %q for %s is not a Tailscale IP", entry.TailscaleIP, entry.Host)
		}
		if _, dup := seenIPs[ip]; dup {
			return fmt.Errorf("duplicate tailscale_ip %s in allowlist", ip)
		}
		seenIPs[ip] = struct{}{}

		for name, ocid := range entry.AllowedSecrets {
			if !secretNameRe.MatchString(name) {
				return fmt.Errorf("invalid secret name %q for %s", name, entry.Host)
			}
			if !secretOCIDRe.MatchString(ocid) {
				return fmt.Errorf("invalid secret OCID for %s/%s", entry.Host, name)
			}
		}

		entry.parsedIP = ip
		a.Hosts[stableID] = entry
	}
	return nil
}

// ValidateSecretName checks that a requested logical secret name obeys the strict
// character and length rules.
func ValidateSecretName(name string) bool {
	return secretNameRe.MatchString(name)
}
