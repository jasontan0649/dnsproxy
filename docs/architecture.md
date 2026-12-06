# DNS Proxy 2.0 — Architecture through Phase 7

## Architectural overview

DNS Proxy 2.0 uses a small, explicit composition root. `cmd/dnsproxy` parses command-line options, selects platform defaults, loads configuration, constructs the logger and resolver, creates the DNS engine and listeners, injects the long-running DNS service into `internal/app`, and installs the platform-appropriate shutdown signal context.

Phase 2 adds inbound UDP/TCP DNS service and outbound Google DoH resolution. Phase 3 adds ECS as an independent request policy. Phase 7 adds optional inbound DoT. UDP, TCP, and DoT share the same handler and engine; transport selection does not change DNS policy behaviour. The outbound resolver remains Google DoH.

## Package responsibilities

| Package | Responsibility | Must not do |
|---|---|---|
| `cmd/dnsproxy` | CLI and composition root; wires concrete implementations | DNS query logic or policy implementations |
| `internal/app` | Own application lifecycle and run injected services | Parse YAML or implement DNS logic |
| `internal/config` | YAML decoding, defaults, strict validation | Start listeners or resolve DNS |
| `internal/platform` | OS-specific default paths and process signals | Contain DNS processing |
| `internal/logging` | Construct configured `slog` logger | Own a package-global logger |
| `internal/dnsserver` | UDP/TCP/DoT lifecycle, request validation, DNS engine and request-policy orchestration | Know DoH HTTP details or contain policy-specific logic |
| `internal/policy/edns` | Ensure one EDNS(0) OPT record and apply configured UDP payload size and DNSSEC OK bit | Select or rewrite ECS subnets |
| `internal/policy/ecs` | Load and validate ECS profiles; derive peer ECS or accept ECS from trusted request clients; strip ECS when disabled | Own DNS listeners or perform upstream resolution |
| `internal/policy/override` | Load and validate exact-domain IPv4 mappings; locally answer matching A queries | Modify AAAA responses, own storage lifecycle, or perform upstream resolution |
| `internal/policy/ipv6filter` | Inspect AAAA, supporting A, and CNAME records against configured IPv4/IPv6/domain rules | Bind sockets, perform recursive client-pipeline lookups, or own resolver transport |
| `internal/policy/cloudflarepreferred` | Validate tested Cloudflare candidate IPv4 addresses and replace eligible Cloudflare A answers using rendezvous hashing | Resolve DNS, perform reachability checks, or alter non-Cloudflare/AAAA records |
| `internal/resolver` | Narrow upstream resolver interface | Apply response policies |
| `internal/resolver/doh` | RFC 8484 HTTP transport to Google Public DNS | Decide which client requests should be accepted |

Future packages such as `internal/storage` and `internal/admin` should be introduced only when their implementation phases begin.

## Dependency direction and request path

```text
cmd/dnsproxy (composition root)
  |-- config / logging / platform
  |-- resolver/doh.GoogleDoH ---- implements ----> resolver.Resolver
  |                                               ^
  |-- dnsserver.Engine ---------------------------|
  |       ^
  |       | implements dns.Handler
  |-- dnsserver.Server (UDP + TCP + optional DoT)
  |
  `-- app.Application (owns service lifecycle)
```

Request path:

```text
Client (UDP, TCP, or DoT)
      |
      v
miekg/dns listener (DoT wraps the TCP listener in TLS)
      |
      v
DNS Engine
  - validate query flag and opcode
  - require exactly one fully-qualified question
  - require class IN
  - accept only A and AAAA
      |
      v
Local response policies
  - exact-domain A-record overrides short-circuit upstream resolution
  - AAAA queries never receive A override records
      |
      v
EDNS request policy (when enabled)
  - ensure one OPT record
  - set UDP payload size and DNSSEC OK bit
  - preserve existing EDNS options
      |
      v
ECS request policy
  - peer mode: derive subnet from transport peer
  - request mode: accept one valid ECS option from a trusted peer
  - disabled mode: strip ECS without replacement
  - select a named profile for peer-derived subnets
      |
      v
resolver.Resolver interface
      |
      v
Google DoH (RFC 8484 POST, application/dns-message)
      |
      v
Validate response ID, opcode, response flag and question
      |
      v
Post-upstream response processors
  - Cloudflare preferred-IP policy runs only for A responses
  - replace existing Cloudflare IPv4 A answers using hostname rendezvous hashing
  - preserve non-Cloudflare answers, AAAA and unrelated DNS records
  - expose the same A transformation through the internal supporting-A hook
  - IPv6 filter runs only for AAAA responses
  - inspect returned IPv6 and CNAME records
  - make a direct supporting A lookup when IPv4/CNAME rules require it
  - supporting-A hooks run only for explicitly opted-in A policies; AAAA filtering is never recursively invoked
      |
      v
Return upstream/filtered DNS message, or a DNS error response
```

`internal/dnsserver` depends on the resolver interface, not the DoH package. The DoH implementation does not know about inbound transport or policy decisions. Local response policies (such as domain overrides) can answer an A query before upstream resolution. Post-upstream response processors operate only after a valid upstream response. The Cloudflare preferred-IP processor changes only eligible existing Cloudflare A answers. The IPv6 processor receives a callback for a supporting A lookup; the engine reuses prepared EDNS/ECS metadata, checks local A response policies, and otherwise calls the resolver directly without recursively invoking the complete response-processor pipeline. Only processors implementing `SupportingAResponseProcessor` are applied to the internal A response, allowing Cloudflare preferred-IP selection to be reused without re-entering AAAA filtering.

## Phase 2 request and error semantics

- A single IN-class A or AAAA question is copied before being handed to the resolver. The EDNS policy (when enabled) configures the OPT payload size and DO bit. The ECS policy strips or replaces only ECS options, preserving unrelated EDNS options.
- Unsupported query types, classes, or opcodes receive `NOTIMP`.
- A missing/multiple question or invalid/non-FQDN name receives `FORMERR`.
- Upstream HTTP/network errors, malformed responses, or response identity mismatches receive `SERVFAIL`.
- A valid upstream response is returned unchanged unless a configured response processor explicitly transforms it. Cloudflare preferred-IP selection applies only to eligible A answers; IPv6 filtering applies only to AAAA responses.

The miekg/dns server also rejects malformed DNS wire messages before the engine and records them through its invalid-message callback.

## Inbound listener lifecycle

The DNS service binds UDP and TCP sockets, plus the optional DoT TCP/TLS socket, before announcing readiness. If any configured bind fails, startup fails and previously opened sockets are closed. All listener servers run concurrently with the same DNS handler. Context cancellation invokes `ShutdownContext` on every configured transport with a bounded shutdown deadline. If any listener exits unexpectedly, the others are shut down and the application reports an error.

The default UDP/TCP addresses are `127.0.0.1:5353`. DoT is disabled by default; its development address is `127.0.0.1:8853`. DoT uses a TLS listener around a TCP socket and requires a configured certificate/key pair. The server enforces TLS 1.2 or newer. The certificate and key are loaded by the composition root; certificate issuance and renewal are intentionally external responsibilities. The defaults avoid privileged ports and prevent accidental public exposure during desktop development. A production deployment can configure TCP 853, but the current service does not yet provide client ACLs or rate limiting; do not expose it publicly until those controls are implemented and reviewed.

## Upstream DoH design

Google Public DNS is queried through the RFC 8484 binary endpoint `https://dns.google/dns-query`. Requests use HTTP POST with `Content-Type` and `Accept` set to `application/dns-message`; the body is a packed DNS message. The resolver uses a reusable HTTP transport, standard TLS certificate verification, a configured timeout, a bounded response body, strict response content-type validation, and no redirect following.

The Google JSON endpoint (`/resolve`) is deliberately not used. It has a different request/response format and would require converting between JSON records and DNS wire messages.

## Configuration schema

```yaml
app:
  name: DNS Proxy 2.0
  environment: development

logging:
  level: info
  format: text

paths:
  data_dir: ""

dns:
  listen:
    udp: "127.0.0.1:5353"
    tcp: "127.0.0.1:5353"
  upstream:
    url: "https://dns.google/dns-query"
    timeout: 5s
  dot:
    enabled: false
    listen: "127.0.0.1:8853"
    certificate_file: tls/server.crt
    private_key_file: tls/server.key
  policies:
    edns:
      enabled: false
      udp_payload_size: 1232
      dnssec_ok: false
    ecs:
      enabled: false
      client_subnet_mode: peer
      trusted_client_cidrs: []
      default_profile: default
      profiles_file: policies/ecs-profiles.json
      optimization_profiles_file: policies/ecs-optimization-profiles.json
      domain_profiles_file: policies/domain-ecs-profiles.json
    overrides:
      enabled: false
      file: policies/overrides.json
    ipv6_filter:
      enabled: false
      file: policies/ipv6_block.json
    cloudflare_preferred:
      enabled: false
      all_domains: false
      candidate_ips_file: policies/cloudflare-low-latency-ips.txt
      cloudflare_ranges_file: policies/cloudflare-ipv4-ranges.txt
      domains_file: policies/cloudflare-preferred-domains.json
```

`dns.listen.udp` and `dns.listen.tcp` are independent host:port addresses. Optional `dns.dot` configuration provides a separate TLS listener, certificate file, and private-key file. Certificate paths are resolved relative to the active YAML file. The upstream URL must be HTTPS; the timeout is a positive Go duration string. Unknown YAML fields are rejected so configuration cannot silently claim to enable a feature that has not been implemented.

## Filesystem strategy

| Purpose | Linux | Windows |
|---|---|---|
| Configuration | `/etc/dnsproxy` | `%ProgramData%\DNSProxy` |
| Persistent data | `/var/lib/dnsproxy` | `%ProgramData%\DNSProxy\data` |
| TLS material | `/etc/dnsproxy/tls` | `%ProgramData%\DNSProxy\tls` |
| Executable | `/usr/local/bin/dnsproxy` | installation directory, `dnsproxy.exe` |

Only the platform package knows OS-specific defaults. Runtime code never infers configuration from the executable directory or current working directory.

## Startup and dependency injection

1. Parse `--config`, `--check-config`, and `--version`.
2. Resolve and load exactly one YAML document; apply defaults, reject unknown keys, and validate.
3. If DoT is enabled, resolve certificate/key paths relative to the YAML file, load the PEM pair, and construct a TLS configuration with a TLS 1.2 minimum.
4. Resolve the data directory using platform defaults or a path relative to the config file.
5. Construct the `slog` logger and configured upstream DoH resolver.
6. Construct the configured EDNS/ECS request policies and load enabled JSON policy files (domain overrides, IPv6 filtering, and Cloudflare preferred-IP data) relative to the active YAML file.
7. Construct the DNS engine with local response policies, post-upstream response processors, request policies, the resolver interface, and logger.
8. Construct the UDP/TCP/optional DoT server with the engine as its shared `dns.Handler`.
9. Inject the DNS server into `app.Application` as a long-running service.
10. Run under an OS-aware signal context; cancellation shuts down every configured listener.

No package-level mutable application state or hidden `init()` service initialization is used.

## Testing strategy

- Engine unit tests use an in-memory resolver fake to verify A/AAAA forwarding, unsupported query types, malformed question sets, upstream failure, mismatched upstream responses, request-policy injection and transport-peer IP extraction.
- EDNS unit tests verify OPT creation, UDP payload size, DO-bit handling, preservation of existing options, and consolidation of multiple OPT records.
- ECS unit tests verify IPv4 `/24` and IPv6 `/64` masking, replacement of duplicate ECS options, peer/request/disabled modes, trusted-client restrictions, preservation of other EDNS options, no-IP behaviour, strict JSON loading, profile validation, and exact/longest-suffix domain selection.
- Domain override tests verify strict JSON loading, domain and IPv4 validation, case-insensitive exact matching, local A-answer generation, AAAA pass-through, EDNS metadata on local replies, and upstream bypass for overridden A queries.
- IPv6 filtering tests verify IPv4/IPv6 CIDR validation, allowed and blocked AAAA answers, CNAME exact/suffix matching, supporting A lookup for IPv4/CNAME rules, use of local A overrides, propagation of prepared EDNS settings, fail-closed supporting lookup errors, and that ordinary A queries are untouched.
- Cloudflare preferred-IP tests verify strict candidate/range/domain loading, Cloudflare range membership, rendezvous hashing determinism and distribution, exact-domain allowlisting, replacement of only Cloudflare A answers, non-Cloudflare/AAAA/unrelated record preservation, TTL handling, duplicate replacement deduplication, no answer manufacture, and reuse by the internal supporting-A hook.
- DoH tests use `httptest` to verify RFC 8484 POST headers and wire payload, HTTP status handling, content type, malformed/oversized body, and response identity.
- DNS server integration tests bind loopback ephemeral ports, issue actual UDP, TCP, and TLS-authenticated DoT DNS queries, and then verify graceful cancellation. DoT configuration tests cover disabled defaults, required certificate/key paths, certificate-pair loading, mismatched keys, and TLS 1.2 minimum enforcement.
- The GitHub Actions matrix runs native tests on Windows and Linux, and cross-builds Windows AMD64, Linux AMD64, and Linux ARM64.

## Deferred scope

Domain overrides are exact-match IPv4 A-record rules loaded at startup; wildcard matching, hot reload, runtime editing, and atomic admin updates remain deferred to the administration phase. IPv6 filtering rules are also loaded at startup; hot reload remains deferred. Administration APIs, client ACLs, rate limiting, systemd integration, and production deployment remain deferred.


## Cloudflare preferred IPv4 policy

`internal/policy/cloudflarepreferred` is an immutable response processor. It
uses three external files: a tested candidate IPv4 list, Cloudflare's published
IPv4 CIDR feed, and (in allowlist mode) a strict JSON exact-domain list. The
Cloudflare CIDRs are data, not duplicated in source code. The maintained source
is `https://www.cloudflare.com/ips-v4`; refresh the file deliberately during
configuration maintenance. The service does not fetch the feed during DNS
requests or startup. Candidates outside the currently configured Cloudflare
prefixes fail validation.

The processor replaces only existing Cloudflare IPv4 A records in the Answer
section of successful IN-class A responses. It leaves non-Cloudflare A answers,
AAAA/CNAME records, authority/additional sections, and responses with no eligible
Cloudflare A record unchanged. It does not manufacture answers. When multiple
Cloudflare A records for the same owner are replaced by the same selected IP,
the duplicates are collapsed and the lowest original TTL is retained.

The hostname-to-candidate mapping uses SHA-256 rendezvous hashing over the
normalized hostname and candidate IP. The result is deterministic and does not
depend on file order. The processor also implements the engine's explicit
supporting-A hook, allowing Phase 5's internal A lookup to use the same mapping
without recursively running the IPv6 filter. No health check or failover is
performed.


## Administration service (Phase 8)

The optional administration HTTP service is composed beside the DNS listener
using `app.Group`. It is disabled by default and accepts loopback listen
addresses only. Authentication uses a bearer token read once from a local
secret file; the token is never returned by the API. Remote access should be
provided through a trusted overlay-network reverse proxy, not by binding the
HTTP service to a public interface.

The frontend is embedded in the executable. The API exposes runtime status, a
bounded in-memory diagnostic log view, and a fixed allowlist of policy document
identifiers. Policy writes are validated using the existing policy loaders and
atomically persisted through `internal/storage`. The DNS engine continues to
use immutable startup policy snapshots, so saved documents require an
application restart before they affect DNS request processing.
