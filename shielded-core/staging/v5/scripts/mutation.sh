#!/usr/bin/env bash
# Mutation testing of the hand-written constraints and of the row program (about 5 minutes on
# 16 threads). Writes results/mutation-constraints.json and results/mutation-program.json.
set -uo pipefail
source "$(dirname "$0")/../env.sh"
cd "$V5_SRC"
mkdir -p results
export V5_RESULTS="$V5_SRC/results"
cargo +$V5_TC test --release --test mutation -- --ignored --nocapture --test-threads=1 "$@" 2>&1 | grep -v "^\s*Compiling" | tee "$V5_OUT/mutation.log" | grep -E "MUTATION|score|SURVIVOR|ANOMALY|candidate|isolating|test result|panicked|left:|right:|FREE|^  "
