# DNS Proxy 2.0

A modular, cross-platform Go DNS proxy. The repository currently implements **Phase 1 — Clean Foundation** and **Phase 2 — Core DNS Functionality**: strict YAML configuration, structured logging, an A/AAAA DNS processing engine, UDP/TCP listeners, and a Google Public DNS RFC 8484 DoH resolver.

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

On Windows, test in a second terminal using interactive `nslookup`:

```text
nslookup
set port=5353
server 127.0.0.1
example.com
```

Exit `nslookup` with `exit`. Use `Ctrl+C` in the server terminal to stop DNS Proxy 2.0.

The opt-in external integration test can be run when network access to Google Public DNS is available:

```powershell
$env:DNSPROXY_INTEGRATION = '1'
go test ./internal/resolver/doh -run TestGoogleDoHLiveResolution -v
Remove-Item Env:DNSPROXY_INTEGRATION
```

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

## Not implemented yet

Phase 2 does **not** include DoT, ECS, domain overrides, IPv6 filtering, Cloudflare preferred IP selection, policy hot reload, an administration interface, ACLs, or rate limiting. These will be introduced in their planned phases. VPS deployment is intentionally deferred until the application is complete.

## Configuration scope

Only settings actively used by the implemented features are accepted. Unknown YAML fields are rejected. Production configuration, policy data, TLS private keys, runtime data, and generated binaries must remain outside source control.

See [`docs/architecture.md`](docs/architecture.md) for package boundaries, dependency direction, the request path, lifecycle design, and known scope limits.
