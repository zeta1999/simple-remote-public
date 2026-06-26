# simple-remote

> **Status: coming soon.**

A remoting layer for [`limited-shell`](https://github.com/zeta1999/limited-shell-public): run a capability-scoped shell session on a remote host, carried over [`simple-network`](https://github.com/zeta1999/simple-network-public).

Part of [**simple tools**](https://zeta1999.github.io/renoir42/simple-tools.html) — small, composable Rust libraries for building tooling fast from a harness.

## Idea

Same authority model as `limited-shell`, but the host is somewhere else. An agent acts on a remote machine under explicit resource and policy limits, over a post-quantum secure channel. No ambient SSH trust — just the scope you grant.

## Dependencies (planned)

- [`limited-shell-public`](https://github.com/zeta1999/limited-shell-public) — the scoped execution model
- [`simple-network-public`](https://github.com/zeta1999/simple-network-public) — transport + PQC secure channel

## License

MIT OR Apache-2.0
