# DNS Proxy 2.0 — Phase 1 and Phase 2 Architecture

## Architectural overview

DNS Proxy 2.0 uses a small, explicit composition root. `cmd/dnsproxy` parses command-line options, selects platform defaults, loads configuration, constructs the logger and resolver, creates the DNS engine and listeners, injects the long-running DNS service into `internal/app`, and installs the platform-appropriate shutdown signal context.

Phase 2 adds inbound UDP/TCP DNS service and outbound Google DoH resolution. The same handler and engine are shared by UDP and TCP; the transport does not determine query-policy behaviour.

## Package responsibilities

| Package | Responsibility | Must not do |
|---|---|---|
| `cmd/dnsproxy` | CLI and composition root; wires concrete implementations | DNS query logic or policy implementations |
| `internal/app` | Own application lifecycle and run injected services | Parse YAML or implement DNS logic |
| `internal/config` | YAML decoding, defaults, strict validation | Start listeners or resolve DNS |
| `internal/platform` | OS-specific default paths and process signals | Contain DNS processing |
| `internal/logging` | Construct configured `slog` logger | Own a package-global logger |
| `internal/dnsserver` | UDP/TCP lifecycle, request validation, DNS engine | Know DoH HTTP details or contain future policy-specific logic |
| `internal/resolver` | Narrow upstream resolver interface | Apply response policies |
| `internal/resolver/doh` | RFC 8484 HTTP transport to Google Public DNS | Decide which client requests should be accepted |

Future packages such as `internal/policy/...`, `internal/storage`, and `internal/admin` should be introduced only when their implementation phases begin.

## Dependency direction and request path

```text
cmd/dnsproxy (composition root)
  |-- config / logging / platform
  |-- resolver/doh.GoogleDoH ---- implements ----> resolver.Resolver
  |                                               ^
  |-- dnsserver.Engine ---------------------------|
  |       ^
  |       | implements dns.Handler
  |-- dnsserver.Server (UDP + TCP)
  |
  `-- app.Application (owns service lifecycle)
```

Request path:

```text
Client (UDP or TCP)
      |
      v
miekg/dns listener
      |
      v
DNS Engine
  - validate query flag and opcode
  - require exactly one fully-qualified question
  - require class IN
  - accept only A and AAAA for Phase 2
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
Return upstream DNS message, or a DNS error response
```

`internal/dnsserver` depends on the resolver interface, not the DoH package. The DoH implementation does not know about inbound transport or policy decisions. A and AAAA requests follow the same engine and resolver path; no special IPv6 supporting lookup exists yet.

## Phase 2 request and error semantics

- A single IN-class A or AAAA question is forwarded unchanged at the DNS-message level (the request is copied before being handed to the resolver).
- Unsupported query types, classes, or opcodes receive `NOTIMP`.
- A missing/multiple question or invalid/non-FQDN name receives `FORMERR`.
- Upstream HTTP/network errors, malformed responses, or response identity mismatches receive `SERVFAIL`.
- A valid upstream response is returned without rewriting its answer, authority, additional, TTL, DNSSEC or EDNS data.

The miekg/dns server also rejects malformed DNS wire messages before the engine and records them through its invalid-message callback.

## Inbound listener lifecycle

The DNS service binds both UDP and TCP sockets before announcing readiness. If either bind fails, startup fails and the other socket is closed. Both listener servers then run concurrently. Context cancellation invokes `ShutdownContext` on both transports with a bounded shutdown deadline. If either listener exits unexpectedly, the other is shut down and the application reports an error.

The default addresses are `127.0.0.1:5353` for UDP and TCP. This avoids privileged ports and prevents accidental public exposure during desktop development. A future deployment configuration may choose a different bind address, but the current Phase 2 service does not yet provide client ACLs or rate limiting; do not expose it publicly until those controls are implemented and reviewed.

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
```

`dns.listen.udp` and `dns.listen.tcp` are independent host:port addresses. The upstream URL must be HTTPS; the timeout is a positive Go duration string. Unknown YAML fields are rejected so configuration cannot silently claim to enable a feature that has not been implemented.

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
3. Resolve the data directory using platform defaults or a path relative to the config file.
4. Construct the `slog` logger.
5. Construct the configured upstream DoH resolver.
6. Construct the DNS engine with the resolver interface and logger.
7. Construct the UDP/TCP server with the engine as its `dns.Handler`.
8. Inject the DNS server into `app.Application` as a long-running service.
9. Run under an OS-aware signal context; cancellation shuts down both listeners.

No package-level mutable application state or hidden `init()` service initialization is used.

## Testing strategy

- Engine unit tests use an in-memory resolver fake to verify A/AAAA forwarding, unsupported query types, malformed question sets, upstream failure and mismatched upstream responses.
- DoH tests use `httptest` to verify RFC 8484 POST headers and wire payload, HTTP status handling, content type, malformed/oversized body, and response identity.
- DNS server integration tests bind a loopback ephemeral port and issue actual UDP and TCP DNS queries before checking graceful cancellation.
- The GitHub Actions matrix runs native tests on Windows and Linux, and cross-builds Windows AMD64, Linux AMD64, and Linux ARM64.

## Deferred scope

Phase 2 does not implement inbound DoT, ECS, domain overrides, IPv6 filtering, Cloudflare preferred IPv4 substitution, policy hot reload, administration APIs, client ACLs, rate limiting, systemd integration, or production deployment. Each feature is to be introduced with its own tests and configuration contract in its planned phase.
