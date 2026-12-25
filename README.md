<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/raylimit-icon-white.svg">
    <img src="assets/logo/raylimit-icon.svg" alt="RayLimit icon" width="144">
  </picture>
</p>

<h1 align="center">RayLimit</h1>

<p align="center">Reconcile-aware traffic shaping for Xray runtimes on Linux.</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-111111" alt="License: AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/go-1.22%2B-00ADD8" alt="Go 1.22+">
  <img src="https://img.shields.io/badge/status-beta-111111" alt="Beta status">
  <a href="https://pdyrust.github.io/RayLimit/"><img src="https://img.shields.io/badge/docs-English-0A7EA4" alt="Documentation"></a>
  <a href="https://t.me/PdYrust"><img src="https://img.shields.io/badge/Telegram-%40PdYrust-229ED9?logo=telegram&logoColor=white" alt="Telegram channel"></a>
</p>

RayLimit is a Linux CLI for discovering Xray runtimes, inspecting runtime state, and applying guarded speed limiters with dry-run-first workflows. A daemon keeps applied limits in place, so a limit means "this should be so" rather than "this was so once".

The implemented speed limiter families are validated and actively developed. Their concrete execution scopes depend on the runtime evidence and selectors available on the host.

Current public release line: `v0.4.0-beta`.

## Install

From a release package:

```bash
tar -xzf raylimit_v0.4.0-beta_linux_amd64.tar.gz
cd raylimit_v0.4.0-beta_linux_amd64
sudo ./scripts/install.sh
```

From a local checkout:

```bash
make build
sudo ./scripts/install.sh
```

The installer verifies the release `SHA256SUMS` before copying anything into place and refuses to continue if a file does not match. Pass `--skip-checksum` to bypass verification (not recommended). `update.sh` performs the same check.

The installer also enables and starts `raylimit.service`, the daemon that keeps your limits in place. To install the command without it, pass `--no-service`; to install it without starting it, `--no-start`.

## Recent Changes

Highlights since the previous release line. See the [documentation hub](https://pdyrust.github.io/RayLimit/) for details.

- **Sanaei-fork support.** Discovery recognizes `sanaei*` fork binaries in addition to vanilla `xray`/`xray-core`. When a fork's `StatsUserOnline` service is not enabled, live session queries now report a clear, actionable error instead of a silent "no sessions".
- **Plain-text `tc`/`nft` fallback.** State parsing works on hosts whose `tc` or `nft` ignore JSON (`-j`) output and on hosts whose `tc` prints malformed JSON (iproute2 5.15, Ubuntu 22.04), falling back to plain text automatically.
- **A daemon that keeps limits in place.** `limit --execute` stores the limit as a rule, and `raylimit daemon` re-applies the stored rules every few seconds: clients who connect later are limited, limits survive a restart of Xray or the server, and the limit of a client that goes offline is released. The installer enables it as `raylimit.service`, which systemd restarts if it exits. The daemon never guesses: with no Xray running, or more than one, it skips the rule and the report says why and what to write.
- **Each user of an inbound at their own speed.** `limit --inbound <tag> --per-ip` asks Xray who is on that inbound and gives every user a separate limit at the requested rate. Users of other inbounds are not touched. Needs a protocol with a user list (VLESS, VMess, Trojan) and online tracking.
- **See where traffic is lost.** The server reaches the origin fast and the client is slow, so Xray queues about 2.5 MB per connection that the client has not received; if the client drops, that traffic is paid for and never used. The `Buffer` section of a `limit --inbound` report says whether the inbound caps that queue, and prints the per-inbound config that adds the cap when it does not. For upload it checks the outbounds too. One value, `32768`, suits every speed and does not cost throughput.
- **`--name` tells two Xrays apart.** Every Xray on a host is named `xray`. `--name` now also matches the config a runtime runs or the binary it runs, which stay the same across a restart.
- **One API call to see who is online.** Observing sessions asked Xray once per online user; at 60 users that took half a second. It is one call now, about 10 ms whatever the count, with the same evidence.
- **Idempotent re-apply.** Re-applying a limit against an already-managed device preserves existing sibling classes and filters instead of tearing the tree down, with an execution-time recovery backstop.
- **Binary-override flags.** `--xray-binary`, `--tc-binary`, `--nft-binary`, and `--container-cli` (each with a `RAYLIMIT_*` env equivalent) let you point RayLimit at non-standard binaries.
- **Checksum-verified install.** `install.sh` and `update.sh` verify the packaged `SHA256SUMS`.
- **Online users on vanilla Xray.** The online-user name Xray reports (`user>>>alice>>>online`) is now reduced to the email before the per-user lookup, so `per_ip` sees live clients on vanilla Xray-core instead of reporting no evidence.
- **Limits survive a restart.** Limiter identity follows the executable path (host process) or container id instead of the PID, so `limit --remove` finds a limit after Xray restarts. Limits applied by older builds are found too.
- **`--ip all` is really runtime-local now.** The shared baseline is a filter keyed on the runtime's socket mark instead of a `matchall` that shaped the whole device, including every other service on it. Add `streamSettings.sockopt.mark` to the runtime's client inbounds; without a mark `--ip all` is refused rather than throttling the host.
- **Remove and re-apply on Ubuntu 22.04.** `tc` from iproute2 5.15 prints u32 filter options as malformed JSON; RayLimit now re-reads the filter state in plain text. A `--remove` no longer aborts on a filter that is already absent.

## Current Speed Limiter Families

| Speed limiter | Current release truth                                                                                                                                                                                |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ip`          | Validated and concrete for a runtime-local `--ip all` baseline, specific per-IP overrides, and specific per-IP unlimited exceptions, including native IPv6 within the current attachment assumptions |
| `inbound`     | Validated and concrete when readable runtime configuration proves one concrete TCP listener for the selected inbound tag. With `--per-ip`, each user of that inbound is limited separately |
| `outbound`    | Validated and concrete when readable runtime configuration proves one unique non-zero outbound socket mark without proxy indirection                                                                 |

## Common Commands

```bash
raylimit --help
raylimit discover
raylimit --xray-binary /opt/fork/stealth-fork-amd64 discover
raylimit inspect --pid 1234
raylimit limit --pid 1234 --inbound api-in --device eth0 --direction upload --rate 2048
raylimit limit --pid 1234 --inbound in-10m --per-ip --device eth0 --direction download --rate 1310720 --execute
raylimit daemon --once
systemctl status raylimit.service
```

The `--execute` command limits every user of `in-10m` at 10 Mbps and stores the limit as a rule. The daemon keeps it from there: a user who connects later is limited, and the limit is still there after a restart. `raylimit daemon --once` shows what the daemon would do right now without starting it.

## Global Flags

Place global flags **before** the subcommand (`raylimit --xray-binary /path discover`, not `raylimit discover --xray-binary /path`). A flag wins over its environment variable.

`--xray-binary` is for forks with a non-xray binary name. RayLimit finds an Xray process by its executable name, so a fork named `stealth-fork-amd64` is invisible until you point `--xray-binary` at its path (or its bare name); it is then discovered like any other runtime and its binary is used for API queries. A fork already named `xray*` or `sanaei*` needs no flag.

| Flag                    | Environment variable      | Purpose                                                                  |
| ----------------------- | ------------------------- | ------------------------------------------------------------------------ |
| `--xray-binary <path>`  | `RAYLIMIT_XRAY_BINARY`    | Discover a running fork whose binary path or name is not an xray name, and use it for API queries |
| `--container-cli <name>`| `RAYLIMIT_CONTAINER_CLI`  | Container CLI for discovery and queries (default `docker`; `podman`, `nerdctl`) |
| `--tc-binary <path>`    | `RAYLIMIT_TC_BINARY`      | Override the `tc` binary path                                            |
| `--nft-binary <path>`   | `RAYLIMIT_NFT_BINARY`     | Override the `nft` binary path                                           |
| `--log-level <level>`   | `RAYLIMIT_LOG_LEVEL`      | Diagnostic verbosity: `error\|warn\|info\|debug` (default `error`)       |

The `daemon` command takes `--interval` (env `RAYLIMIT_DAEMON_INTERVAL`, default `5s`). The daemon's rules live in `RAYLIMIT_STATE_DIR` (default `/var/lib/raylimit`), which `limit --execute` writes to as well.

The `limit` command additionally accepts `--skip-privilege-check` (env `RAYLIMIT_SKIP_PRIVILEGE_CHECK`) to skip the up-front privilege check and trust `CAP_NET_ADMIN`; real `tc` commands still enforce `EPERM`. `--once` with `--execute` applies a limit one time without storing a rule.

## Documentation

[Open the documentation hub](https://pdyrust.github.io/RayLimit/).

## Development

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for working style and pull-request expectations.

Common local checks:

```bash
make test         # go vet + full test suite
make test-race    # test suite under the race detector
make vet          # go vet across all packages
make vuln         # govulncheck across all packages
make shellcheck   # shellcheck the release shell scripts
```

## Project

-   Creator: YrustPd
-   Repository: https://github.com/PdYrust/RayLimit

## License

under the GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).
