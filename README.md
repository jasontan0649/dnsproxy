# DNS Proxy 2.0

A clean, modular, cross-platform Go DNS proxy. The repository currently implements **Phase 1 — Clean Foundation** only: configuration loading and validation, structured logging, platform defaults, version output, startup, and graceful shutdown. DNS listeners and policies are intentionally not implemented yet.

## Requirements

- Go 1.23 or newer can compile this baseline; use the currently supported Go 1.27.x toolchain for development and security updates. CI tests with Go 1.27.x.
- Windows 10/11 or Debian/Ubuntu Linux for native execution.

## Quick start on Windows

```powershell
Copy-Item .\configs\config.example.yaml .\configs\config.local.yaml
# Edit paths.data_dir in config.local.yaml to: ..\.local-data
go run .\cmd\dnsproxy --config .\configs\config.local.yaml
```

Build a Windows AMD64 executable:

```powershell
.\scripts\build-windows.ps1
.\dist\windows-amd64\dnsproxy.exe --version
```

## Quick start on Debian/Ubuntu

For a local non-root development run, create a local config and choose a writable data directory:

```bash
cp configs/config.example.yaml configs/config.local.yaml
# Set paths.data_dir to: ../.local-data
go run ./cmd/dnsproxy --config ./configs/config.local.yaml
```

Build Linux AMD64 and ARM64 binaries:

```bash
./scripts/build-linux.sh
./dist/linux-amd64/dnsproxy --version
```

For a production installation, place configuration under `/etc/dnsproxy/config.yaml` and allow the service account to write to `/var/lib/dnsproxy`. Do not run the eventual DNS service as root merely to bind port 53; use a dedicated account and `CAP_NET_BIND_SERVICE` where appropriate.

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

On Windows, use `./scripts/test-all.ps1` from PowerShell to run native tests and cross-build the supported targets.

## Configuration scope

Phase 1 intentionally accepts only `app`, `logging`, and `paths`. DNS listeners, DoH upstream, DoT, ECS, overrides, IPv6 filtering, Cloudflare preferred IPs, and admin settings will be introduced incrementally with their implementation and tests. Unknown YAML keys are rejected.

See [`docs/architecture.md`](docs/architecture.md) for package boundaries, dependency direction, path strategy, and startup design.
