# Source from the repository root. Keep tool caches and temporary writes in this lane.
export CARGO_HOME="$PWD/probes/HE1069/.work/cargo"
export TMPDIR="$PWD/probes/HE1069/.work/tmp"
export RUSTC_WRAPPER=
export RUSTFLAGS=-Zthreads=1
export CARGO_ENCODED_RUSTFLAGS=-Zthreads=1
export CARGO_NET_OFFLINE=true
export HF_HOME="$PWD/probes/HE1069/.work/huggingface"
export XDG_CACHE_HOME="$PWD/probes/HE1069/.work/cache"
export PYTHONDONTWRITEBYTECODE=1
