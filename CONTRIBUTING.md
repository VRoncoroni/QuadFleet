# Contributing to QuadFleet

Thanks for your interest! Bug reports, documentation fixes and pull requests are welcome.

## Getting started

```bash
git clone https://github.com/vroncoroni/quadfleet && cd quadfleet
make demo          # local demo with fake systemd, http://127.0.0.1:8080
make test          # unit tests
make e2e           # end-to-end scenario with the real binaries
make lint          # golangci-lint, ESLint, shellcheck
```

Tooling: Go (version from `go.mod`), Node.js ≥ 20 (web UI lint/tests only), golangci-lint v2, shellcheck.

golangci-lint must be built with a Go version at least as recent as the `toolchain` of `go.mod`. If the release binary is older, build it from source: `go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest`.

## Repository layout

| Path | Content |
| --- | --- |
| `cmd/quadfleet-agent` | Host binary: mTLS agent, SSH wrapper, helper |
| `cmd/quadfleet-server` | Control plane and its administration CLI |
| `internal/hostops` | Quadlet discovery and the systemctl/journalctl/podman calls (runs as the target user) |
| `internal/agent` | Agent/wrapper dispatcher, privilege backends, helper entry point |
| `internal/server/…` | Store (SQLite), RBAC, connectors, auth (local + OIDC), HTTP API |
| `internal/validate`, `internal/mask`, `internal/pki` | Input validation, secret masking, certificate authority |
| `internal/testutil` | Fake systemctl/journalctl/podman, in-process SSH server, fake OIDC provider |
| `web/` | Embedded web UI (vanilla ES modules, no build step) and its tests |
| `deploy/` | systemd units, host provisioning scripts, sample configuration, Quadlet file |
| `test/e2e` | End-to-end scenario (`-tags e2e`) |
| `test/integration` | Real-host integration test (systemd + Podman), run in CI |

## Guidelines

- Keep the security model intact:
  - validate every external value (`internal/validate`);
  - never run a shell;
  - never use `innerHTML` in the UI;
  - every state-changing action must be authorised by RBAC and audited.
- Add tests with every change. Host-side code can be tested with the fakes in `internal/testutil`.
- Run `make lint test e2e` before opening a pull request. CI also runs the real-host integration test.
- Commit messages: short imperative summary line, with details in the body when useful.

By contributing, you agree that your contributions are licensed under the Apache License 2.0.
