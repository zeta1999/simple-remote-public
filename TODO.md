# TODOs (deferred work)

## Still open (honest leftovers)

- **`client exec` / `client tui` are not capability-scoped.** Pairing authenticates
  the peer. limited-shell policy applies only to `run-script`. Direct exec is an
  authenticated remote shell.
- **Interactive TUI is a thin PTY passthrough** (ratatui + vt100), not
  `simple-ui-widgets`. That is not leftover duplication to delete: editor/PTY
  have real consumers here (SSH-style pipes, `client tui`, `exec interactive`).
  The improvement is a shared PTY/editor widget that this crate can drive over
  the wire, not dropping local passthrough.
- **No overlay / multi-hop transport.** Session is a direct `simple-network`
  connection. Tor/I2P and cluster pairing are not implemented here.
- **Disconnect / idle hardening.** `PtyEnd` exists; a mid-session drop should
  always tear down the remote PTY without deadlock. Idle timeout and
  server-side command allowlists are still open.

## Future improvements (when wiring `simple-ui`)

These are tracked on `simple-ui` today; do not claim them here until this crate
consumes `simple-ui-widgets`:

- `simple-ui`'s `tui` crate still carries its own candlestick/editor/PTY copies
  instead of exporting them from `simple-ui-widgets`. Keep editor/PTY — they
  matter for SSH-pipe / remote interactive sessions — but share one
  implementation so `simple-remote` can embed it instead of a local vt100 copy.
- IPC still only acks updates; it does not apply them to a live AST.
- Chart zoom/pan/overlay and a reusable data-binding helper are still missing.
- `simple-ui` has no sibling path deps (self-contained).

## Platform CI

- [x] Run tests and CI on **linux/arm64** and **linux/amd64** via Docker on Mac
  (QEMU for amd64).
