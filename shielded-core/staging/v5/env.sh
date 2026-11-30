# Source inside WSL Ubuntu-22.04. Build outputs never go into the repository.
export V5_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export V5_OUT="${V5_OUT:-$HOME/lathen-staging-v5}"
case "$V5_OUT" in *.tools*|*.runtime*) echo "refusing output dir $V5_OUT" >&2; return 1 2>/dev/null || exit 1;; esac
export CARGO_TARGET_DIR="$V5_OUT/target"
export V5_TC=nightly
export V5_WASM_BINDGEN="$HOME/lathen-browser-proving/tools/bin/wasm-bindgen"
mkdir -p "$V5_OUT"
[ -f "$HOME/.cargo/env" ] && source "$HOME/.cargo/env"
