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

[ -f Cargo.lock ] || cargo generate-lockfile --quiet
cargo audit --deny warnings
bash -n scripts/test_e2e.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile tests_blackbox/*.py
./scripts/verify_req_traceability.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B - <<'PY'
import pathlib, yaml
for p in sorted(pathlib.Path("ansible").rglob("*.yml")):
    yaml.safe_load(p.read_text(encoding="utf-8"))
PY
