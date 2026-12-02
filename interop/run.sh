#!/usr/bin/env bash
# Cross-implementation interop matrix for draft-nennemann-wimse-ect-01.
#
# Builds the Rust and Go adapters, a venv with the Python refimpl's dependencies and
# the Python binding (rust-py, built with maturin), then runs matrix.py:
# every implementation verifies the shared Rust test vectors, and every
# implementation verifies the tokens every other one signed.
# Writes INTEROP-RESULTS.md and interop/out/results.json.
# Needs: cargo, go, uv. Exit status 1 if any implementation disagrees.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REFIMPL="$(dirname "$HERE")"
BIN="$HERE/out/bin"
VENV="$HERE/.venv"
mkdir -p "$BIN"

echo "== build Rust adapter"
cargo build -q --release --manifest-path "$REFIMPL/rust/Cargo.toml" --example interop
cp "$REFIMPL/rust/target/release/examples/interop" "$BIN/rust-interop"

echo "== build Go adapter"
(cd "$REFIMPL/go-lang" && go build -o "$BIN/go-interop" ./cmd/interop)

echo "== Python venv (refimpl deps + binding)"
[ -x "$VENV/bin/python" ] || uv venv -q -p 3.12 "$VENV"
uv pip install -q -p "$VENV/bin/python" "PyJWT>=2.8.0" "cryptography>=42.0.0" "$REFIMPL/rust-py" --reinstall-package wimse-ect

echo "== matrix"
"$VENV/bin/python" "$HERE/matrix.py"
