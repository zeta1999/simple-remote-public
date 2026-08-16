<p align="center">
  <img src="assets/logo.svg" alt="simple-remote" width="150"/>
</p>

<h1 align="center">simple-remote</h1>

<p align="center">
  <strong>Run a capability-scoped shell session on a remote host, over a post-quantum secure channel.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/part%20of-simple%20tools-00d4ff.svg" alt="part of simple tools">
  <img src="https://img.shields.io/badge/Rust-2021-orange.svg?logo=rust" alt="Rust">
  <img src="https://img.shields.io/badge/status-alpha-yellow.svg" alt="alpha">
  <img src="https://img.shields.io/badge/over-limited--shell%20%2B%20simple--network-blueviolet.svg" alt="over limited-shell + simple-network">
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="license">
</p>

> **⚠ Alpha.** Pairing authenticates the peer. Direct `client exec` / `client tui` are still an authenticated remote shell — limited-shell policy applies only to `run-script`.

> Part of [**simple tools**](https://zeta1999.github.io/renoir42/simple-tools.html).

## Execution modes

| Mode | How | Behavior |
|------|-----|----------|
| **Batch** (default) | `client exec` or `exec ls` in a script | Capture stdout/stderr; no TTY |
| **Interactive** | `client tui` or `exec interactive mc` in a script | PTY + local TUI key passthrough |

Interactive is **opt-in**. Host chrome is minimal: only `Ctrl+]` opens the control overlay (`Esc`/`r` return to passthrough; `d`/`q` disconnect). Vault password comes from `--password` or `SIMPLE_REMOTE_PASSWORD` (no default).

## Quick commands

```bash
export SIMPLE_REMOTE_PASSWORD=...
simple-remote identity-gen
simple-remote pair --peer SERVER --addr 127.0.0.1:9090 --code <oob> --initiator
simple-remote server --peer CLIENT --listen 127.0.0.1:9090
simple-remote client exec --peer SERVER --command ls -- -la
simple-remote client tui --peer SERVER --command mc
simple-remote client run-script --peer SERVER --script ./test_env/example_interactive.ls
```

## Dependencies

Private tree: `https://github.com/zeta1999/limited-shell-public`, `https://github.com/zeta1999/simple-network-public`, `https://github.com/zeta1999/simple-secrets-public`, `https://github.com/zeta1999/rust-secure-memory-public`.

## License

MIT OR Apache-2.0
