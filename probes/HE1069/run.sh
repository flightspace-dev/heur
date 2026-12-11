#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
# Copy a pre-populated registry rather than let Cargo mutate the host cache.
he1069_cache_source=${CARGO_HOME:-"${HOME}/.cargo"}
mkdir -p probes/HE1069/.work/cargo probes/HE1069/.work/tmp probes/HE1069/evidence
if [ ! -d probes/HE1069/.work/cargo/registry ]; then
    cp -a --reflink=auto "$he1069_cache_source/registry" probes/HE1069/.work/cargo/
fi
. probes/HE1069/env.sh
python3 probes/HE1069/generate_dilution.py
# No engine edits; all network access is disabled for Cargo.
timeout --kill-after=5s 240s cargo +nightly build --locked --offline --bin heur > probes/HE1069/.work/build.log 2>&1
he1069_bin="$PWD/target/debug/heur"
(cd probes/HE1069/repros &&
    timeout --kill-after=5s 180s "$he1069_bin" scan --format json -- \
        cargo +nightly check --locked --offline > ../.work/repros-scan.json 2> ../.work/repros-scan.log)
timeout --kill-after=5s 120s cargo +nightly run --locked --offline \
    --manifest-path probes/HE1069/detector/Cargo.toml -- src \
    > probes/HE1069/evidence/held-out.json 2> probes/HE1069/.work/detector.log
timeout --kill-after=5s 30s probes/HE1069/detector/target/debug/he1069-detector \
    probes/HE1069/repros/src > probes/HE1069/evidence/positive-controls.json
python3 probes/HE1069/summarize.py
