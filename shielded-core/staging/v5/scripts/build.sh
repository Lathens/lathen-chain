#!/usr/bin/env bash
# Builds everything for statement v5 on Linux.
#   build.sh native   native host + generators (portable x86-64, single- and multi-thread capable)
#   build.sh wasm     production wasm (single-threaded) -> pkg/
#   build.sh wasm-test  wasm with the seeded test entries -> $V5_OUT/pkg-test (never shipped)
#   build.sh all
# Build outputs live under $V5_OUT (default ~/lathen-staging-v5); only pkg/ is copied into the
# staging directory.
set -euo pipefail
source "$(dirname "$0")/../env.sh"
cd "$V5_SRC"
step="${1:-all}"

if [[ "$step" == all || "$step" == native ]]; then
  cargo +$V5_TC build --release --features parallel --bins
  mkdir -p "$V5_OUT/bin"
  cp "$CARGO_TARGET_DIR/release/lathen-proof-v5" "$V5_OUT/bin/"
  sha256sum "$V5_OUT/bin/lathen-proof-v5"
  "$V5_OUT/bin/lathen-proof-v5" info
  echo
fi

wasm_build() { # $1 = out dir, $2 = extra cargo args
  local out="$1"; shift
  # getrandom 0.3 needs the backend named explicitly for wasm32-unknown-unknown: the platform
  # CSPRNG (crypto.getRandomValues) through wasm-bindgen.
  CARGO_TARGET_DIR="$V5_OUT/target-wasm$WASM_SUFFIX" RUSTFLAGS='--cfg getrandom_backend="wasm_js"' \
    cargo +$V5_TC build --release --lib --target wasm32-unknown-unknown "$@"
  rm -rf "$out"; mkdir -p "$out"
  "$V5_WASM_BINDGEN" --target web --out-dir "$out" \
    "$V5_OUT/target-wasm$WASM_SUFFIX/wasm32-unknown-unknown/release/lathen_stark_v5.wasm"
}

if [[ "$step" == all || "$step" == wasm ]]; then
  WASM_SUFFIX="" wasm_build "$V5_OUT/pkg"
  # the production artefact must not contain the test entries
  if grep -q "test_only" "$V5_OUT/pkg/lathen_stark_v5.js"; then echo "test entries in production wasm" >&2; exit 1; fi
  # and must take its randomness from the platform CSPRNG
  grep -q "getRandomValues" "$V5_OUT/pkg/lathen_stark_v5.js" || { echo "no getRandomValues import" >&2; exit 1; }
  rm -rf pkg; mkdir -p pkg
  cp "$V5_OUT/pkg/lathen_stark_v5.js" "$V5_OUT/pkg/lathen_stark_v5_bg.wasm" "$V5_OUT/pkg/lathen_stark_v5.d.ts" pkg/
  ( cd pkg && sha256sum lathen_stark_v5_bg.wasm lathen_stark_v5.js > SHA256SUMS && cat SHA256SUMS && ls -l )
fi

if [[ "$step" == all || "$step" == wasm-test ]]; then
  WASM_SUFFIX="-test" wasm_build "$V5_OUT/pkg-test" --features test-seed
  ls -l "$V5_OUT/pkg-test"
fi
