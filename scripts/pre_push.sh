#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export LC_ALL=C

rustc --version
cargo clippy --version

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

mkdir -p target
test_log=$(mktemp ./target/pre-push-tests.XXXXXX)
trap 'rm -f -- "$test_log"' EXIT
cargo test --workspace | tee "$test_log"
if ! awk '
    /^test result:/ {
        summaries++
        if ($0 !~ /; 0 failed; 0 ignored;/) failed = 1
    }
    END { exit (failed || !summaries) }
' "$test_log"; then
    echo "Workspace tests must report zero failed and zero ignored tests." >&2
    exit 1
fi

if tree_out="$(cargo tree -i chrono 2>&1)"; then
    echo "Forbidden dependency 'chrono' detected in dependency tree (use 'time' 0.3)." >&2
    exit 1
elif [[ "$tree_out" != *"did not match any packages"* ]]; then
    echo "Unexpected 'cargo tree -i chrono' failure: $tree_out" >&2
    exit 1
fi
[ -f Cargo.lock ] || cargo generate-lockfile --quiet
cargo audit --deny warnings
bash -n scripts/test_e2e.sh
bash -n scripts/verify_req_traceability.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile tests_blackbox/*.py
./scripts/verify_req_traceability.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B - <<'PY'
import pathlib, yaml
targets = list(sorted(pathlib.Path("ansible").rglob("*.yml")))
for wf_dir in (pathlib.Path(".github/workflows"), pathlib.Path(".forgejo/workflows")):
    if wf_dir.is_dir():
        targets.extend(sorted(wf_dir.glob("*.yml")))
targets.append(pathlib.Path("docker-compose.yml"))
for p in targets:
    yaml.safe_load(p.read_text(encoding="utf-8"))
PY
