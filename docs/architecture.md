# DNS Proxy 2.0 — Phase 1 Architecture

## Architectural overview

DNS Proxy 2.0 uses a small, explicit composition root. `cmd/dnsproxy` parses command-line options, selects platform defaults, loads configuration, constructs the logger, creates the application, and installs the platform-appropriate shutdown signal context. The `internal/app` package owns application lifecycle and will later compose the DNS and administration services.

Phase 1 intentionally starts no network listeners. It proves the cross-platform executable, configuration contract, logging, startup, and shutdown path before DNS behaviour is introduced.

## Package responsibilities

| Package | Responsibility | Must not do |
|---|---|---|
| `cmd/dnsproxy` | CLI, composition root, process exit | DNS policy or query handling |
| `internal/app` | Own application lifecycle and connect services | Parse YAML or implement individual policies |
| `internal/config` | YAML decoding, defaults, strict validation | Resolve OS-specific directories or access live DNS services |
| `internal/platform` | OS-specific default paths and process signals | Contain DNS processing |
| `internal/logging` | Construct configured `slog` logger | Own a package-global logger |

Future packages should be introduced when their phase is implemented: `internal/dnsserver`, `internal/resolver`, `internal/policy/...`, `internal/storage`, and `internal/admin`. Keep the DNS engine independent of transport details; internal supporting lookups should use a resolver-level API rather than re-entering the client request pipeline.

## Dependency direction

```text
cmd/dnsproxy  (composition root)
   |       |       |       |
   v       v       v       v
  app    config  logging platform
   |
   +---- future DNS Server
   +---- future Admin Server
```

`config`, `logging`, and `platform` do not import `app`. Future DNS server and admin components should depend on narrow service interfaces, not on each other's implementation packages. Only the composition root should know the concrete implementations of all services.

## Phase 1 configuration schema

```yaml
app:
  name: DNS Proxy 2.0
  environment: production

logging:
  level: info
  format: text

paths:
  data_dir: ""
```

The first milestone only accepts settings that are actively used. Feature settings such as DoT certificates, upstream DoH, ECS profiles, overrides, IPv6 filtering, and Cloudflare candidate pools will be added with their respective implementations. Unknown YAML fields are rejected to catch spelling mistakes and prevent the config contract from getting ahead of working code.

An empty `paths.data_dir` selects the platform default. A relative value is resolved against the directory containing the selected YAML file, not the process working directory. An explicit `--config` path is resolved by the process as supplied (relative CLI paths are relative to the shell's current directory).

## Filesystem strategy

| Purpose | Linux | Windows |
|---|---|---|
| Configuration | `/etc/dnsproxy` | `%ProgramData%\\DNSProxy` |
| Persistent data | `/var/lib/dnsproxy` | `%ProgramData%\\DNSProxy\\data` |
| TLS material | `/etc/dnsproxy/tls` | `%ProgramData%\\DNSProxy\\tls` |
| Executable | `/usr/local/bin/dnsproxy` | installation directory, `dnsproxy.exe` |

Only `internal/platform/paths_linux.go` and `paths_windows.go` know these operating-system defaults. Runtime code never infers configuration from the executable directory or current working directory. The TLS directory is provisioned for the later DoT phase; this milestone does not read or issue certificates.

On Linux, the process should eventually run as a dedicated unprivileged service account with write access to `/var/lib/dnsproxy`; binding port 53 can be granted with `CAP_NET_BIND_SERVICE` instead of running the entire service as root. On Windows, machine-wide configuration is under `ProgramData`.

## Startup and dependency injection

1. Parse `--config`, `--check-config`, and `--version`.
2. Resolve the explicit config path or the platform default.
3. Load exactly one YAML document, apply defaults, reject unknown keys, and validate.
4. Resolve the data directory using platform defaults or a path relative to the config file.
5. Construct a `slog` logger from configuration.
6. Construct `app.Application` by passing config, paths, build metadata, and logger explicitly.
7. Create an OS-aware signal context: Linux handles interrupt and SIGTERM; Windows handles console interrupt.
8. Run the application lifecycle and return cleanly on cancellation.

No package-level mutable service state or hidden `init()` initialization is used. The build metadata defaults are development placeholders. The supplied build scripts set version, commit, and build time at link time; those values are not modified by application code.

## GitHub workflow

- Develop and run tests natively on Windows with PowerShell and VS Code.
- Push source to GitHub; Actions runs `gofmt`, `go vet`, and `go test` natively on both Windows and Ubuntu.
- A separate CI job cross-builds Windows AMD64, Linux AMD64, and Linux ARM64 binaries.
- Keep production config, policy files, TLS private keys, and runtime data outside the repository. Commit only `configs/config.example.yaml`.
- Release binaries separately from configuration. Deployment and rollback scripts will be added in the deployment phase.
