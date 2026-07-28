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
  <img src="https://img.shields.io/badge/status-coming%20soon-yellow.svg" alt="coming soon">
  <img src="https://img.shields.io/badge/over-limited--shell%20%2B%20simple--network-blueviolet.svg" alt="over limited-shell + simple-network">
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="license">
</p>

> **⚠ Coming soon.**

> Part of [**simple tools**](https://zeta1999.github.io/renoir42/simple-tools.html) — small, composable Rust libraries for building tooling fast from a harness.

---

## Idea

A remoting layer for [`limited-shell`](https://github.com/zeta1999/limited-shell-public): same authority model, but the host is somewhere else. An agent acts on a remote machine under explicit resource and policy limits, carried over [`simple-network`](https://github.com/zeta1999/simple-network-public). No ambient SSH trust — just the scope you grant.

Supports **batch** `exec` (default: capture stdout/stderr) and opt-in **interactive** PTY sessions (`exec interactive …` / `client tui`) so remote TUI apps like `mc` can be driven when the script allows it — with a minimal host hotkey (`Ctrl+]`) so remote keys stay usable.

## Dependencies (planned)

- [`limited-shell-public`](https://github.com/zeta1999/limited-shell-public) — the scoped execution model
- [`simple-network-public`](https://github.com/zeta1999/simple-network-public) — transport + PQC secure channel

## License

MIT OR Apache-2.0
