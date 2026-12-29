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
check_uncompiled() {
    local label="$1"; shift
    local out err_file err status=0
    err_file="$(mktemp)"
    if out="$(CARGO_TERM_COLOR=never "$@" 2>"$err_file")"; then
        err="$(cat "$err_file")"
        rm -f -- "$err_file"
        if [[ -n "$out" ]]; then
            echo "Forbidden dependency '${label}' detected in dependency tree:" >&2
            echo "$out" >&2
            exit 1
        fi
        if [[ "$err" != *"warning: nothing to print."* ]]; then
            echo "Unexpected empty output from '$*' (stderr: $err)" >&2
            exit 1
        fi
    else
        status=$?
        err="$(cat "$err_file")"
        rm -f -- "$err_file"
        if [[ "$status" -ne 101 || "$err" != *"did not match any packages"* ]]; then
            echo "Unexpected '$*' failure (exit ${status}): $err" >&2
            exit 1
        fi
    fi
}
check_uncompiled chrono cargo tree --prefix none --format '{p}' --target all -i chrono
check_uncompiled arrow cargo tree --prefix none --format '{p}' --target all -i arrow
check_uncompiled chrono-tz cargo tree --prefix none --format '{p}' --target all -i chrono-tz
check_uncompiled sea-orm-migration cargo tree --prefix none --format '{p}' --target all -i sea-orm-migration
check_uncompiled tokio-cron-scheduler cargo tree --prefix none --format '{p}' --target all -i tokio-cron-scheduler
# cargo#10801 / sea-orm 2.0.4 weak edge, uncompiled
cargo audit --deny warnings --ignore RUSTSEC-2026-0543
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
