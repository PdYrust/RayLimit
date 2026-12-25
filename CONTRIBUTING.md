# Contributing

RayLimit contributions should improve the project without making it noisier, broader, or less honest about current product scope.

## Before You Start

- Read the current `README.md` and the relevant pages under `docs-site/pages/`.
- Check existing issues before opening a new one or starting overlapping work.
- Prefer one clear change per pull request.
- Open or comment on an issue first if the change would broaden a speed limiter scope, change operator-facing behavior, or reshape a public surface.

## Prerequisites

- **Go 1.22+** (see `go.mod`).
- **make** — all validation flows go through the Makefile.
- **shellcheck** — required only when you touch `scripts/`.
- **npm** — required only when you touch `docs-site/`.

## Working Style

- Preserve current release truth. If a speed limiter is concrete only in a narrow scope, keep that boundary explicit.
- Keep changes reviewable. Small patches with clear reasoning are preferred over broad refactors.
- Update tests when behavior changes.
- Update docs, help text, or output examples when public behavior changes.
- Avoid speculative scaffolding unless it materially improves the current codebase.

## Development Workflow

Use the narrowest validation that matches your change, then include the exact commands in your pull request.

Baseline checks for any Go change:

- `make fmt`
- `make vet`
- `make test` (runs `go vet` then the full suite)
- `make build`

Conditional checks:

- `make test-race` — **required** for any change touching concurrency (goroutines, shared state, channels, `sync`).
- `make vuln` — runs `govulncheck`; run it when you add or update dependencies.
- `make shellcheck` — runs `shellcheck -x scripts/*.sh`; **required** for any change touching `scripts/`.
- `make package` / `make verify-packages` — when you change release packaging or installer behavior.

## Environment Variables For Testing

Each global override flag has a `RAYLIMIT_` environment fallback. The flag wins; the environment variable is the lowest-priority fallback and is consulted only when the flag is not set. This makes env vars convenient for tests and CI without rewriting command lines. The last row is different: it is read by the test suite itself and has no flag.

| Environment variable | Equivalent flag | Notes |
| -------------------- | --------------- | ----- |
| `RAYLIMIT_XRAY_BINARY` | `--xray-binary` | Path or name of a running fork whose binary is not an xray name; also used for API queries |
| `RAYLIMIT_CONTAINER_CLI` | `--container-cli` | `docker` (default), `podman`, `nerdctl` |
| `RAYLIMIT_TC_BINARY` | `--tc-binary` | `tc` binary path |
| `RAYLIMIT_NFT_BINARY` | `--nft-binary` | `nft` binary path |
| `RAYLIMIT_LOG_LEVEL` | `--log-level` | `error\|warn\|info\|debug` (default `error`) |
| `RAYLIMIT_SKIP_PRIVILEGE_CHECK` | `--skip-privilege-check` (`limit`) | Trust `CAP_NET_ADMIN`; real `tc` still enforces `EPERM` |
| `RAYLIMIT_DAEMON_INTERVAL` | `--interval` (`daemon`) | Time between passes (default `5s`, minimum `500ms`) |
| `RAYLIMIT_STATE_DIR` | — (`limit`, `daemon`) | Where the daemon's rules live (default `/var/lib/raylimit`) |
| `RAYLIMIT_RULES_FILE` | `--rules` (`daemon`) | The rules file itself; overrides the path derived from `RAYLIMIT_STATE_DIR` |
| `RAYLIMIT_SKIP_CHECKSUM` | `--skip-checksum` (installer scripts) | Bypass `SHA256SUMS` verification |
| `RAYLIMIT_TEST_XRAY_BINARY` | — (tests only) | Path to a real `xray` executable for the live tests (see below) |

## Tests That Run A Real Xray

Most of the suite is hermetic: every `xray`, `tc`, `nft`, and `docker` call is stubbed, so `make test` needs nothing installed. Those stubs only assume what the runtime returns. A smaller set of tests, named `TestLive…`, run the real thing to keep those assumptions honest.

Two tiers exist:

- **Live Xray tests** (`internal/xraytest`, `internal/discovery/live_xray_test.go`, `internal/cli/live_*_test.go`). They start a real Xray-core on loopback with kernel-chosen ports, drive a SOCKS5 or VLESS client through it, and never run a shaping `tc` command. They need only a real `xray` binary.
- **Live execution tests** (`internal/cli/live_execute_test.go`). They run `raylimit limit --execute` with the real `tc` binary and measure actual throughput on `lo`. Because they shape `lo`, they run only as root inside a pristine network namespace whose kernel provides `htb`, and skip everywhere else.

Both tiers skip when their prerequisites are missing, which is the case in CI. To run them locally, point them at an Xray executable:

```bash
RAYLIMIT_TEST_XRAY_BINARY=/path/to/xray make test
```

To run the execution tier too, do it as root inside a network namespace. The namespace gives the tests a `lo` of their own, so the host's devices and services are never shaped:

```bash
go test -c -o /tmp/cli.test ./internal/cli
sudo ip netns add raylimit-test
sudo ip netns exec raylimit-test ip link set lo up
sudo ip netns exec raylimit-test env RAYLIMIT_TEST_XRAY_BINARY=/path/to/xray \
  /tmp/cli.test -test.run TestLiveExecute -test.v
sudo ip netns del raylimit-test
```

A missing binary or sandbox must only ever skip. A live test that fails is a real behaviour change, either in RayLimit or in Xray, and must not be silenced by loosening the test.

When adding one:

- Put reusable process plumbing in `internal/xraytest` rather than in the test file.
- Assert on values Xray really produces. `internal/xraytest`'s own tests pin those values; extend them if you rely on a new one.
- Make the client connect from `127.0.0.2`, not `127.0.0.1`. Xray ignores a client whose source address is exactly `127.0.0.1`, so such a test would pass vacuously or fail misleadingly.
- **Discover through a provider that reports only the Xray the test started.** Other tests in the package run their own Xray at the same time. A test that discovers through `/proc` sees all of them, and anything that refuses to pick one of several runtimes then skips. `daemon_test_helpers_test.go` has `singleRuntimeProvider` for this.
- **Read a queue or a process only once it has settled, not after a fixed sleep.** Under a full parallel run Xray can take a moment to start; a fixed sleep reads a half-filled queue and calls it the steady state. `xraytest.settleQueued` waits for the value to stop growing.
- **Never run `raylimit daemon` without `--once` from a test.** It loops until stopped.
- Before trusting a new live test, confirm it fails against the behaviour it guards. A test that passes both before and after a fix proves nothing.

### Values Xray Pins, Not Assumptions

Several live tests exist because Xray behaves in a way that is easy to get wrong, and a wrong assumption there is silent:

- An online user is reported as a stats record, `user>>>alice>>>online`, not as the email.
- Online tracking is a policy setting, `policy.levels.<n>.statsUserOnline`. The `StatsUserOnline` API service alone reports nobody.
- `sockopt.customSockopt` is accepted with a wrong shape and then never applied. `system` must be exactly `linux`, `network` exactly `tcp`, and `level` and `opt` must be numbers. `"Linux"`, `"IPPROTO_TCP"` or any padding all look like a valid config and do nothing.
- `TCP_NOTSENT_LOWAT` on an inbound bounds the queue for a slow client without costing throughput. `SO_SNDBUF` does not: it throttles.
- For upload, the cap has to be on the outbound as well; one on the inbound alone does not reach the socket upload leaves on.
- `inbounduser` works for VLESS, VMess and Trojan only; a SOCKS inbound is not a user manager.

If a change depends on one of these, change the test that pins it first, and say why.

## Tests For The systemd Unit

`internal/cli/service_unit_test.go` reads `packaging/raylimit.service` and locks what makes the daemon able to see Xray (the capabilities it keeps) and what keeps it contained (the sandbox directives), plus its restart and stop behaviour. Where `systemd-analyze` is installed it also lets systemd verify the unit.

The unit's restrictions were found by running the service for real, not by reading documentation. If you tighten it, do that too: install with `scripts/install.sh`, start an Xray as another user from a directory only that user can read, and confirm `sudo raylimit daemon --once` still reports the rule as kept rather than failed. Then `scripts/uninstall.sh` to clean up.

## Adding a New Xray-Family Binary To Detection

Detection prefix-matches a normalized binary basename (lowercase, trailing `.exe` removed) against an allowlist.

1. Add the new lowercase basename prefix to `xrayRuntimeAliases` in `internal/discovery/xray_runtime_alias.go`. If the binary is a fork that needs fork-specific behavior, also add it to `sanaeiRuntimeAliases` (or the relevant fork list).
2. Because matching is a prefix match, you only need the stem — `xray` already covers `xray-linux-amd64`, and the truncated `/proc/<pid>/comm` form.
3. Add a test case alongside the existing alias tests asserting the new binary matches (and, for a fork, that it is distinguished from vanilla `xray`/`xray-core`).
4. Run `make test`.

## Adding a New Global Flag

Global overrides follow one wiring pattern in `internal/cli/cli.go`:

1. Add a field to the `cliOverrides` struct.
2. Add a `case` in `globalOverrideTarget` mapping the flag name to that field.
3. Add the `RAYLIMIT_*` fallback in `resolveOverrides` (flag wins; env is the fallback).
4. Add a one-line entry to the global-overrides help text.
5. Thread the resolved value to its consumer.
6. Add tests mirroring the existing override tests (flag parsing, env fallback, flag-wins-over-env, default behavior).

Keep the env-var name consistent with the existing `RAYLIMIT_` convention and document it in `README.md` and `docs-site/` when it is user-facing.

## Reproducible Builds

The build stamps a UTC build time into the binary. Set `SOURCE_DATE_EPOCH` to a fixed Unix timestamp to make it deterministic:

```bash
SOURCE_DATE_EPOCH=0 make build
SOURCE_DATE_EPOCH=0 make build
```

Two builds with the same `SOURCE_DATE_EPOCH` must produce byte-identical binaries (compare with `sha256sum`). When unset, the current time is used. Reproducibility via `SOURCE_DATE_EPOCH` relies on GNU `date` (the Linux target).

## Pull Request Checklist

Each item is verifiable with a concrete command:

- [ ] `make test` passes (add `make test-race` if the change touches concurrency).
- [ ] `make vet` is clean.
- [ ] `make shellcheck` is clean (only if you changed `scripts/`).
- [ ] `make vuln` is clean (only if you changed dependencies).
- [ ] Docs updated — `README.md` and/or `docs-site/` — if user-facing behavior, flags, or output changed.
- [ ] Reproducibility holds — two `SOURCE_DATE_EPOCH=0 make build` runs match (only if you changed build/packaging).
- [ ] The PR description explains what changed, why, and how it was validated — without pasting implementation code.

A good pull request makes four things easy to review: what changed, why it changed, how it was validated, and whether docs, help text, or operator-facing output changed. If a change is intentionally narrow, say so. If it leaves a boundary in place, say that too.

## Licensing

By contributing to RayLimit, you agree that your contributions will be distributed under the repository's AGPL-3.0 license.
