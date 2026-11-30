#!/usr/bin/env bash
# ad hoc: run cargo with the staging environment. usage: t.sh <cargo args...>
source "$(dirname "$0")/../env.sh"
cd "$V5_SRC"
cargo +$V5_TC "$@"
