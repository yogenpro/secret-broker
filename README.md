# secret-broker

Stateless, read-only Tailscale `WhoIs` → OCI Vault secret broker.

## Design

- **Binds strictly to a Tailscale IP:port** (`100.64.0.0/10` or `fd7a:115c:a1e0::/48`); refuses `0.0.0.0`, `::`, LAN, and public addresses.
- **Strictly read-only API** (zero write/list endpoints):
  - `GET /healthz`: probes local `tailscaled` via `/localapi/v0/status` (`BackendState == "Running"`), returns `{"ok":true,"tailscale_whois_ok":true}`.
  - `POST /v1/secret`: requires `Sec-X-Tailscale-No-Browsers: 1`, `Content-Type: application/json`, and `{"name":"<logical-name>"}` (`<= 4096` bytes).
- **Four-factor peer authorization** via Tailscale LocalAPI `WhoIs` over `/run/tailscale/tailscaled.sock`:
  1. `Node.StableID` present in the read-only allowlist JSON.
  2. TCP peer IP matches the allowlist's pinned `tailscale_ip` and `WhoIs.Node.Addresses`.
  3. Required tag (e.g. `tag:server`) present in `WhoIs.Node.Tags`.
  4. Requested secret name present in that host's `allowed_secrets` map.
- **Zero state and zero disk cache**: fetches `CURRENT` secret bundles directly from OCI Vault using Instance Principal authentication, refusing unpopulated Terraform placeholder sentinels.
- **Metadata-only JSON audit logs**: emits structured JSON lines (`startup`, `heartbeat`, `secret_access`) to stdout with zero secret values, lengths, or OCIDs.

## Deployment Note

When running in Docker, use `network_mode: host` so the broker sees each peer's real Tailscale source `IP:port` (rather than a bridge NAT gateway address) and can reach OCI IMDS (`169.254.169.254`). Mount `/run/tailscale:/run/tailscale:ro` so socket recreation across `tailscaled` restarts is transparent.
