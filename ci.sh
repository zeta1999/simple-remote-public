#!/usr/bin/env bash
set -euo pipefail
echo "Running CI for simple-remote..."
echo "==> fmt"
cargo fmt -- --check
echo "==> clippy"
cargo clippy --all-targets -- -D warnings
echo "==> test"
cargo test
echo "CI completed successfully!"
