# DNS Proxy 2.0

A modular, cross-platform Go DNS proxy. The repository implements the clean foundation, core UDP/TCP DNS resolution, optional inbound DNS over TLS (DoT), Google DoH upstream resolution, EDNS(0), ECS, exact-domain IPv4 overrides, IPv4/IPv6/CNAME filtering for AAAA responses, and optional Cloudflare preferred IPv4 selection.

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

- Inbound DNS over UDP and TCP is enabled. Optional inbound DNS over TLS (DoT) is also available on a separately configured listener; see Phase 7 below.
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

Policy hot reload, an administration interface, client ACLs, and rate limiting remain planned. VPS deployment is intentionally deferred until the application is complete. DoT is implemented as an optional inbound transport, but public exposure should wait until client ACLs and rate limiting are implemented and reviewed.

## Configuration scope

Only settings actively used by the implemented features are accepted. Unknown YAML fields are rejected. Production configuration, policy data, TLS private keys, runtime data, and generated binaries must remain outside source control.

See [`docs/architecture.md`](docs/architecture.md) for package boundaries, dependency direction, the request path, lifecycle design, and known scope limits.

## Phase 6 — Cloudflare preferred IPv4 addresses

The optional Cloudflare preferred-IP response processor is configured under
`dns.policies.cloudflare_preferred`:

```yaml
dns:
  policies:
    cloudflare_preferred:
      enabled: false
      all_domains: false
      candidate_ips_file: policies/cloudflare-low-latency-ips.txt
      cloudflare_ranges_file: policies/cloudflare-ipv4-ranges.txt
      domains_file: policies/cloudflare-preferred-domains.json
```

The candidate file contains one operator-tested IPv4 address per line. The
pool may be empty; in that case the feature is enabled but responses remain
unchanged. Every non-empty candidate must be an IPv4 address contained in one
of the configured Cloudflare IPv4 CIDR prefixes. Duplicate candidates are
deduplicated. Candidate addresses are never embedded in Go source code.

`cloudflare-ipv4-ranges.txt` is the classification source used by the policy.
The supplied snapshot is sourced from Cloudflare's official plain-text feed:
<https://www.cloudflare.com/ips-v4>. Refresh it from that source when
reviewing/updating the deployment configuration. For example, on PowerShell:

```powershell
Invoke-WebRequest -Uri "https://www.cloudflare.com/ips-v4" -OutFile .\configs\policies\cloudflare-ipv4-ranges.txt
```

On Debian/Ubuntu:

```bash
curl -fsS https://www.cloudflare.com/ips-v4 -o configs/policies/cloudflare-ipv4-ranges.txt
```

The application does not fetch or update provider ranges during DNS request
processing. This keeps startup deterministic and avoids an implicit runtime
network dependency. Candidate entries that are no longer inside the refreshed
Cloudflare ranges cause startup validation to fail, so the candidate list can
be reviewed at the same time.

When `all_domains` is true, every eligible query hostname is considered. When
false, `cloudflare-preferred-domains.json` is a strict JSON exact-domain
allowlist:

```json
{
  "domains": ["example.com", "www.example.net"]
}
```

Domain matching is case-insensitive and ignores a trailing root dot. Wildcards
and implicit subdomain matching are not supported. Only successful IN-class A
responses are processed. The policy replaces existing Cloudflare IPv4 A
records in the Answer section; it does not create A records, replace non-
Cloudflare addresses, or modify AAAA, CNAME, authority, or additional records.

A SHA-256 rendezvous (highest-random-weight) hash of the normalized hostname
and each candidate address selects the preferred address. Selection does not
depend on candidate-file order. The same hostname and unchanged candidate pool
therefore select the same address. Adding or removing candidates remaps only
hostnames whose highest score changes. If multiple Cloudflare A answers for
one hostname are replaced by the same address, duplicate replacement records
are collapsed and the lowest original TTL is retained.

The same A-response transformation is exposed through the engine's explicit
supporting-A hook, so Phase 5's internal upstream A lookup uses the same
preferred-IP selection without recursively invoking the AAAA response processor.
Explicit local A overrides are resolved before upstream response processors and
remain authoritative. The
feature does not perform reachability checks and does not guarantee that a
selected address is currently reachable; health checking and failover remain
out of scope.

The policy is disabled by default. Enable it only after adding addresses you
have tested from the intended ISP/network. Keep `all_domains: false` and use a
small exact-domain allowlist while validating it.


## Phase 7 — DNS over TLS (DoT)

Phase 7 adds an optional inbound DNS-over-TLS listener. DoT and the existing
UDP/TCP listeners share the same DNS engine and policies. The upstream resolver
remains Google DoH; inbound DoT and outbound DoH are separate transports.

DoT is disabled by default and binds to loopback on an unprivileged development
port when enabled. Configure it under `dns.dot`:

```yaml
dns:
  dot:
    enabled: true
    listen: "127.0.0.1:8853"
    certificate_file: tls/server.crt
    private_key_file: tls/server.key
```

Certificate and private-key paths are resolved relative to the active YAML file.
The application loads and validates the PEM certificate/key pair at startup and
when `--check-config` is used. The listener enforces TLS 1.2 or newer. DNS Proxy
does not issue, renew, or download certificates. Use an externally managed
certificate in production (for example, a Certbot-managed certificate on
Linux), and ensure the service account can read the private key. Never commit
private keys or production certificates to source control.

For local Windows development, the repository includes a development-only
self-signed certificate generator:

```powershell
go run .\scripts\generate-dev-dot-cert.go
```

It writes a short-lived certificate and private key under `.local-data\tls\`,
which is ignored by Git. In `configs/config.local.yaml`, point `certificate_file`
and `private_key_file` to `../.local-data/tls/server.crt` and
`../.local-data/tls/server.key`, then set `enabled: true`. The helper certificate
is only for localhost testing and must not be used in production.

To let Doggo verify the local self-signed certificate on Windows, import the
certificate into the current user's trusted root store. Capture its thumbprint
so you can remove exactly this development certificate after testing:

```powershell
$dotCert = Import-Certificate -FilePath .\.local-data\tls\server.crt -CertStoreLocation Cert:\CurrentUser\Root
$dotThumbprint = $dotCert.Thumbprint
```

Start DNS Proxy, then query the DoT listener from another terminal (the
certificate contains `localhost` and loopback IP subject alternative names):

```powershell
doggo A example.com @tls://127.0.0.1:8853 --tls-hostname=localhost --timeout=10s --time
doggo AAAA example.com @tls://127.0.0.1:8853 --tls-hostname=localhost --timeout=10s --time
```

After local testing, remove the exact development certificate imported above:

```powershell
Remove-Item "Cert:\CurrentUser\Root\$dotThumbprint"
```
Do not disable certificate verification as a production workaround.

The conventional public DoT port is TCP 853. It can be configured explicitly
(for example, `0.0.0.0:853`) when deployment is ready. On Linux, a non-root
service needs an appropriate capability or service-manager socket/port setup
to bind a privileged port. The default remains loopback-only because client
ACLs and rate limiting are not implemented yet; do not expose the recursive
resolver publicly until access controls are implemented and reviewed.

UDP, TCP, and DoT listeners are all bound before startup is reported. Context
cancellation shuts down every configured listener using the same bounded
shutdown deadline. DoT uses the same DNS handler, response policies, and Google
DoH resolver as the other inbound transports.

## Web administration (Phase 8)

The optional web administration interface is disabled by default. It binds to
loopback only and requires a bearer token stored in a local file.

1. Generate a token from the repository root:

   ```powershell
   .\scripts\generate-admin-token.ps1
   ```

2. Enable the local administration listener in `config.local.yaml`:

   ```yaml
   admin:
     enabled: true
     listen: "127.0.0.1:8080"
     token_file: ../.local-data/admin.token
   ```

3. Start DNS Proxy and open `http://127.0.0.1:8080/` in a browser.
4. Obtain the token locally with `Get-Content .\\.local-data\\admin.token` and enter it in the page.

The browser keeps the token in memory only. The API uses bearer-token
authentication, same-origin checks for writes, restrictive security headers,
fixed policy-document identifiers, validation before writes, and atomic file
replacement. Policy changes are persisted but require restarting DNS Proxy;
the running engine uses immutable startup policy snapshots.

The admin HTTP listener rejects non-loopback bind addresses. For remote access,
keep it on loopback and put a trusted authenticated overlay-network HTTPS proxy
in front of it. Do not expose the admin HTTP listener directly to the Internet.
