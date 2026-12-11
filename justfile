# heuristic-rs — https://just.systems
#
# Usage: just <recipe> [host]
# List all recipes: just --list
#
# Host targets for skill symlinks:
#   claude  -> $CLAUDE_CONFIG_DIR/skills/heur  (default ~/.claude)
#   codex   -> $CODEX_HOME/skills/heur         (default ~/.codex)
#   agy     -> ~/.gemini/config/skills/heur
#   agents  -> $AGENTS_DIR/skills/heur         (default ~/.agents)
#   both    -> claude + codex
#   all     -> claude + codex + agy + agents

set shell := ["bash", "-euo", "pipefail", "-c"]

repo       := justfile_directory()
claude_dir := env("CLAUDE_CONFIG_DIR", home_directory() / ".claude")
codex_dir  := env("CODEX_HOME", home_directory() / ".codex")
agents_dir := env("AGENTS_DIR", home_directory() / ".agents")
agy_dir    := home_directory() / ".gemini" / "config"

# Show available recipes
default:
    @just --list --unsorted

# Install both the `heur` binary and the `heur` agent skill
install host="all": install-bin (install-skill host)

# Type-check the stable `heur` crate (zero rustc_private)
check-core:
    cargo +stable check --locked --workspace --exclude heur-hir

# Run stable unit and integration tests for `heur` (nightly-free)
test-core:
    cargo +stable test --locked -p heur

# Build the floating-nightly `heur-hir` compiler driver companion
build-hir:
    cargo +nightly build --locked -p heur-hir --bin heur-hir

# Run nightly unit and cross-binary E2E tests for `heur-hir`
test-hir:
    cargo +stable build --locked -p heur --bin heur
    cargo +nightly test --locked -p heur-hir

# Build and install stable `heur` (and optionally nightly `heur-hir`) into ~/.cargo/bin
install-bin with_hir="true":
    cargo +stable install --path {{quote(repo / "crates/heur-core")}} --force
    if [[ "{{with_hir}}" == "true" ]]; then cargo +nightly install --path {{quote(repo / "crates/heur-hir")}} --force; fi

# Symlink skills/heur into host skill roots (live; never clobbers a real directory)
install-skill host="all":
    #!/usr/bin/env bash
    set -euo pipefail
    src="$(cd {{quote(repo)}} && pwd -P)/skills/heur"
    host_rows=$(just -f {{quote(repo / "justfile")}} _skill_dirs {{quote(host)}})
    while IFS=$'\t' read -r name config; do
        printf '=== %s (%s)\n' "$name" "$config"
        if [[ ! -d "$config" ]]; then
            printf '  absent — skipped\n'
            continue
        fi
        mkdir -p "$config/skills"
        dst="$config/skills/heur"
        if [[ -L "$dst" ]]; then
            old=$(readlink "$dst")
            if [[ "$old" == "$src" ]]; then
                printf '  heur  already live -> %s\n' "$src"
                continue
            fi
            tmp=$(mktemp -d "$config/skills/.link-XXXXXX")
            ln -s "$src" "$tmp/link"
            mv -Tf "$tmp/link" "$dst" 2>/dev/null || python3 -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$tmp/link" "$dst"
            rmdir "$tmp"
            printf '  heur  retargeted (was %s)\n' "$old"
        elif [[ -e "$dst" ]]; then
            printf '  heur  SKIPPED — %s is a real directory, not a symlink\n' "$dst"
        else
            ln -s "$src" "$dst"
            printf '  heur  linked -> %s\n' "$src"
        fi
    done <<<"$host_rows"

# Remove heur skill symlinks that point into this repo
uninstall-skill host="all":
    #!/usr/bin/env bash
    set -euo pipefail
    src="$(cd {{quote(repo)}} && pwd -P)/skills/heur"
    host_rows=$(just -f {{quote(repo / "justfile")}} _skill_dirs {{quote(host)}})
    while IFS=$'\t' read -r name config; do
        dst="$config/skills/heur"
        if [[ -L "$dst" ]]; then
            real_tgt=$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$dst" 2>/dev/null || echo "")
            if [[ "$real_tgt" == "$src" ]]; then
                rm "$dst"
                printf '%-8s unlinked %s\n' "$name" "$dst"
            else
                printf '%-8s kept %s (-> %s)\n' "$name" "$dst" "$real_tgt"
            fi
        fi
    done <<<"$host_rows"

# Show where the heur skill is installed
skill-status host="all":
    #!/usr/bin/env bash
    set -euo pipefail
    src="$(cd {{quote(repo)}} && pwd -P)/skills/heur"
    host_rows=$(just -f {{quote(repo / "justfile")}} _skill_dirs {{quote(host)}})
    while IFS=$'\t' read -r name config; do
        dst="$config/skills/heur"
        if [[ ! -d "$config" ]]; then
            state="host absent"
        elif [[ -L "$dst" ]]; then
            real_tgt=$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$dst" 2>/dev/null || echo "")
            if [[ "$real_tgt" == "$src" ]]; then state="live -> $src"
            else state="symlink -> $real_tgt"; fi
        elif [[ -d "$dst" ]]; then
            state="copy (not symlink)"
        else
            state="not installed"
        fi
        printf '%-8s %-42s %s\n' "$name" "$dst" "$state"
    done <<<"$host_rows"

# Install the heur skill via npx skills (global, non-interactive; pass extra flags e.g. `-a claude-code`)
[positional-arguments]
skills-add *args:
    npx --yes skills add {{quote(repo)}} -s heur -g -y "$@"

# Run the full repository gate (fmt, unit + integration tests, fixture verifiers)
gate:
    sh {{quote(repo)}}/scripts/gate

@_skill_dirs host:
    case "{{host}}" in \
        claude) printf 'claude\t%s\n' "{{claude_dir}}" ;; \
        codex)  printf 'codex\t%s\n'  "{{codex_dir}}" ;; \
        agy)    printf 'agy\t%s\n'    "{{agy_dir}}" ;; \
        agents) printf 'agents\t%s\n' "{{agents_dir}}" ;; \
        both)   printf 'claude\t%s\ncodex\t%s\n' "{{claude_dir}}" "{{codex_dir}}" ;; \
        all)    printf 'claude\t%s\ncodex\t%s\nagy\t%s\nagents\t%s\n' "{{claude_dir}}" "{{codex_dir}}" "{{agy_dir}}" "{{agents_dir}}" ;; \
        *) echo "unknown host '{{host}}' (expected claude|codex|agy|agents|both|all)" >&2; exit 2 ;; \
    esac
