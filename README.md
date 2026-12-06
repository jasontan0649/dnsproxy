# DNS Proxy 2.0

A modular, cross-platform Go DNS proxy. The repository implements the clean foundation, core UDP/TCP DNS resolution, EDNS(0), ECS, exact-domain IPv4 overrides, and optional IPv4/IPv6/CNAME filtering for AAAA responses.

## Requirements

- Go 1.26 or newer. The pinned `github.com/miekg/dns` v1.1.74 module declares Go 1.26.0.
- Windows 10/11 or Debian/Ubuntu Linux for native execution.
- Network access during the first dependency download.

## Quick start on Windows

```powershell
Copy-Item .\configs\config.example.yaml .\configs\config.local.yaml
# Keep dns.listen.udp and dns.listen.tcp on 127.0.0.1:5353 for local testing.
# Set paths.data_dir to: ../.local-data
go mod tidy
go test ./...
go vet ./...
go run .\cmd\dnsproxy --config .\configs\config.local.yaml
```

Build a Windows AMD64 executable:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\scripts\build-windows.ps1
.\dist\windows-amd64\dnsproxy.exe --version
```

## Quick start on Debian/Ubuntu

For local development:

```bash
cp configs/config.example.yaml configs/config.local.yaml
# Set paths.data_dir to: ../.local-data
go mod tidy
go test ./...
go vet ./...
go run ./cmd/dnsproxy --config ./configs/config.local.yaml
```

Build Linux AMD64 and ARM64 binaries:

```bash
./scripts/build-linux.sh
./dist/linux-amd64/dnsproxy --version
```

## Phase 2 DNS behaviour

- Inbound DNS over UDP and TCP is enabled.
- The default listeners are `127.0.0.1:5353` for both protocols. This is intentional: the application is not yet protected by access controls or rate limiting, so do not bind it to a public interface during development.
- Only IN-class A and AAAA questions are processed. Other query types/classes receive `NOTIMP`; malformed requests receive `FORMERR`.
- Upstream requests use Google Public DNS at `https://dns.google/dns-query` with RFC 8484 binary DNS messages over HTTPS POST.
- The upstream timeout defaults to 5 seconds. TLS certificate verification remains enabled; redirects are not followed.
- Upstream errors or mismatched responses produce `SERVFAIL`.

Example configuration:

```yaml
dns:
  listen:
    udp: "127.0.0.1:5353"
    tcp: "127.0.0.1:5353"
  upstream:
    url: "https://dns.google/dns-query"
    timeout: 5s
```

Start the server:

```powershell
go run .\cmd\dnsproxy --config .\configs\config.local.yaml
```

For manual tests, use Doggo from a second terminal (replace port 5353 if your local configuration uses another port):

```powershell
doggo A example.com @udp://127.0.0.1:5353 --timeout=10s --time
doggo AAAA example.com @udp://127.0.0.1:5353 --timeout=10s --time
doggo A example.com @tcp://127.0.0.1:5353 --timeout=10s --time
```

Use `Ctrl+C` in the server terminal to stop DNS Proxy 2.0.

The opt-in external integration test can be run when network access to Google Public DNS is available:

```powershell
$env:DNSPROXY_INTEGRATION = '1'
go test ./internal/resolver/doh -run TestGoogleDoHLiveResolution -v
Remove-Item Env:DNSPROXY_INTEGRATION
```


## Phase 3 — EDNS Client Subnet

ECS is implemented as an independent request policy and is **disabled by default**. In `peer` mode, the policy derives the client address from the inbound UDP/TCP peer address, removes ECS options supplied by the client, and injects exactly one ECS option into the upstream request copy. In `request` mode, it accepts one valid client-supplied ECS option only from a peer in `trusted_client_cidrs`. In `disabled` mode, supplied ECS options are stripped and no replacement is injected. Other EDNS options are preserved.

The three external JSON policy files are located by default relative to the active YAML configuration file:

- `policies/ecs-profiles.json` defines named ECS profiles and their optimization-profile references.
- `policies/ecs-optimization-profiles.json` defines IPv4 and IPv6 source prefix lengths.
- `policies/domain-ecs-profiles.json` maps exact domains or suffixes to named ECS profiles.

The supplied `balanced` optimization profile uses IPv4 `/24` and IPv6 `/64`. `regional` uses `/16` and `/48`; `precise` uses `/32` and `/128`. ECS `source_scope` defaults to `0`. Exact domain rules take precedence over suffix rules; among suffix rules, the longest matching suffix wins. Suffix matching includes both the apex domain and its subdomains. The configured `source_scope` must be `0`, as RFC 7871 requires for ECS queries. If a client includes an ECS option, its source prefix length is treated as a privacy ceiling: the proxy never sends a more-specific prefix than the client allowed. A client `/0` request suppresses outgoing client-subnet disclosure.

To enable ECS in `configs/config.local.yaml`, add:

```yaml
dns:
  policies:
    ecs:
      enabled: true
      default_profile: default
      profiles_file: policies/ecs-profiles.json
      optimization_profiles_file: policies/ecs-optimization-profiles.json
      domain_profiles_file: policies/domain-ecs-profiles.json
```

The policy files are templates in `configs/policies/`. In production, keep their deployed copies beside the production YAML file (for example, `/etc/dnsproxy/policies/` on Linux or `%ProgramData%\DNSProxy\policies\` on Windows). ECS sends a client subnet to the configured upstream resolver; enable it only if that disclosure is acceptable for your deployment.

ECS supports three client-subnet modes:

- `peer`: ignore any client-supplied ECS and derive a subnet from the actual UDP/TCP peer address (the default and recommended production mode).
- `request`: accept one valid ECS option supplied by the DNS request only when the transport peer matches one of `trusted_client_cidrs`. Untrusted peers fall back to peer-derived ECS. This is useful for controlled tests and explicitly trusted forwarders.
- `disabled`: remove client-supplied ECS and never inject ECS.

Example trusted request-mode configuration for local Doggo testing (merge this under `dns.policies`):

```yaml
dns:
  policies:
    edns:
      enabled: true
      udp_payload_size: 1232
      dnssec_ok: false
    ecs:
      enabled: true
      client_subnet_mode: request
      trusted_client_cidrs:
        - "127.0.0.1/32"
        - "::1/128"
      default_profile: default
      profiles_file: policies/ecs-profiles.json
      optimization_profiles_file: policies/ecs-optimization-profiles.json
      domain_profiles_file: policies/domain-ecs-profiles.json
```

EDNS(0) configuration is independent of ECS. When enabled, the EDNS policy ensures one OPT record, applies the configured UDP payload size, and sets or clears the DNSSEC OK (DO) bit while preserving other EDNS options. The ECS policy then adds, replaces, or strips only the ECS option. `dnssec_ok: true` requests DNSSEC-related records; it does not make this proxy a DNSSEC validator. The implementation logs the actual upstream EDNS/ECS settings at DEBUG level.

## CLI

```text
dnsproxy --version
dnsproxy --config /path/to/config.yaml --check-config
dnsproxy --config /path/to/config.yaml
```

With no `--config`, the application looks for the platform default:

- Linux: `/etc/dnsproxy/config.yaml`
- Windows: `%ProgramData%\DNSProxy\config.yaml`

Relative `paths.data_dir` values are anchored to the configuration file's directory. The application does not depend on the current working directory or executable directory for production configuration discovery.

## Local quality checks

```bash
gofmt -w ./cmd ./internal
go vet ./...
go test ./...
go build ./cmd/dnsproxy
```

On Windows, run `./scripts/test-all.ps1` from PowerShell to run native tests and cross-build Windows AMD64, Linux AMD64, and Linux ARM64.

## Phase 4: Domain overrides

Phase 4 adds an optional exact-domain IPv4 A-record override policy. It is
configured under `dns.policies.overrides` and reads a strict JSON document
relative to the active YAML configuration file:

```yaml
dns:
  policies:
    overrides:
      enabled: false
      file: policies/overrides.json
```

Example `configs/policies/overrides.json`:

```json
{
  "overrides": {
    "example.com": "192.0.2.10",
    "internal.example.com": "10.0.0.5"
  }
}
```

Only exact, case-insensitive domain matches are supported; wildcard and suffix
rules are deliberately not part of this phase. Each mapping must contain a
valid IPv4 address. An A query matching an entry is answered locally with a
300-second TTL and does not reach the upstream resolver. AAAA queries never
receive an A record; they continue through normal upstream resolution. Other
supported query validation behaviour is unchanged.

The override catalogue is loaded and validated during startup. Changes to the
JSON file require an application restart. Runtime editing, atomic persistence,
and administration APIs are reserved for the later administration phase.
Overrides are disabled by default.


## Phase 5 — IPv6 response filtering

IPv6 filtering is an optional response processor configured under `dns.policies.ipv6_filter`. It reads the `policies/ipv6_block.json` file relative to the active YAML configuration. The policy supports IPv4 and IPv6 addresses/CIDR prefixes plus CNAME target rules:

```yaml
dns:
  policies:
    ipv6_filter:
      enabled: true
      file: policies/ipv6_block.json
```

Example `configs/policies/ipv6_block.json`:

```json
{
  "ipv4": ["198.51.100.0/24", "203.0.113.10"],
  "ipv6": ["2001:db8:dead::/48"],
  "cname": [
    {"domain": "blocked.example", "match": "suffix"},
    {"domain": "exact-block.example", "match": "exact"}
  ]
}
```

Address entries accept either a CIDR prefix or a single IP address (treated as `/32` or `/128`). CNAME rules support `exact` and label-aware `suffix` matching. A suffix rule matches the apex domain and its subdomains, but not lookalike names such as `notblocked.example`.

The filter runs only for IN-class AAAA queries after a valid upstream AAAA response. Returned AAAA addresses are checked against IPv6 rules, and CNAME targets are checked against CNAME rules. When IPv4 or CNAME rules require it, the engine makes one internal supporting A lookup. That lookup reuses the prepared upstream EDNS/ECS metadata and can use local A-record overrides, but it bypasses the general response-processor pipeline so it cannot recursively invoke IPv6 filtering. Only a processor that explicitly implements the supporting-A hook can transform this internal A response (for example, a future preferred-IPv4 policy). Ordinary A queries are not modified. If any configured rule blocks the result, the client receives a NOERROR response with an empty Answer section; the OPT record and Authority section are retained, while other Additional data is removed. A failed required supporting A lookup returns SERVFAIL rather than silently bypassing the configured filter. Filtering is disabled by default.

## Not implemented yet

Inbound DoT, Cloudflare preferred IP selection, policy hot reload, an administration interface, ACLs, and rate limiting remain planned. VPS deployment is intentionally deferred until the application is complete.

## Configuration scope

Only settings actively used by the implemented features are accepted. Unknown YAML fields are rejected. Production configuration, policy data, TLS private keys, runtime data, and generated binaries must remain outside source control.

See [`docs/architecture.md`](docs/architecture.md) for package boundaries, dependency direction, the request path, lifecycle design, and known scope limits.
