#!/usr/bin/env python3
"""Black-box STDD test runner for simply_fw_rules_manager (Python 3 stdlib only).

Usage:
  PYTHONDONTWRITEBYTECODE=1 CHROMIUM_NO_SANDBOX=1 python3 -B tests_blackbox/run_blackbox.py
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.server
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = REPO_ROOT / "target" / "debug" / "simply_fw_rules_manager"
_LOGGER = logging.getLogger(__name__)
_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def load_active_reqs() -> list[str]:
    """Extract active REQ-XXX identifiers from docs/specs/FEATURES.md, excluding REMOVED sections."""
    features_file = REPO_ROOT / "docs" / "specs" / "FEATURES.md"
    reqs: list[str] = []
    removed_level: int | None = None
    for line in features_file.read_text(encoding="utf-8").splitlines():
        hd = re.match(r"^(#{1,6})\s+(.*)$", line)
        if hd:
            level = len(hd.group(1))
            title = hd.group(2)
            if re.search(r"\bREMOVED\b", title, re.IGNORECASE):
                removed_level = level if removed_level is None else min(removed_level, level)
            elif removed_level is not None and level <= removed_level:
                removed_level = None
        if removed_level is not None:
            continue
        m = re.match(r"^###\s+(REQ-\d{3})\b", line)
        if m and m.group(1) not in reqs:
            reqs.append(m.group(1))
    return reqs


ALL_REQS = load_active_reqs()


class SyntheticMockServer:
    """Thread-safe local HTTP server on 127.0.0.1:0 mocking Docker Engine & Hook Executor."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._routes: dict[str, dict[str, Any]] = {}
        self.requests_log: list[dict[str, Any]] = []
        self.write_errors: list[str] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle(self, method: str) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                clen = int(hdrs.get("content-length", "0") or "0")
                raw_body = self.rfile.read(clen) if clen > 0 else b""
                with parent._lock:
                    parent.requests_log.append(
                        {"method": method, "path": self.path, "headers": hdrs, "body": raw_body}
                    )
                    route = parent._routes.get(path)

                if route is None:
                    body = json.dumps({"error": "Not found"}).encode("utf-8")
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if callable(route.get("handler")):
                    route["handler"](self, hdrs, raw_body)
                    return

                status = int(route.get("status", 200))
                resp_headers: dict[str, str] = dict(route.get("headers", {}))
                body = route.get("body", b"")
                if isinstance(body, (dict, list)):
                    body = json.dumps(body).encode("utf-8")
                    resp_headers.setdefault("Content-Type", "application/json")
                elif isinstance(body, str):
                    body = body.encode("utf-8")

                self.send_response(status)
                for k, v in resp_headers.items():
                    self.send_header(k, v)
                if "Content-Length" not in resp_headers:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    try:
                        self.wfile.write(body)
                    except (BrokenPipeError, ConnectionResetError) as exc:
                        with parent._lock:
                            parent.write_errors.append(f"{method} {self.path}: {exc}")
                        _LOGGER.debug(
                            "Mock server client disconnected during %s %s: %s",
                            method,
                            self.path,
                            exc,
                        )

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port: int = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def url(self, path: str = "") -> str:
        if path and not path.startswith("/"):
            path = "/" + path
        return f"http://127.0.0.1:{self.port}{path}"

    def set_route(
        self,
        path: str,
        body: bytes | str | dict[str, Any] | list[Any] = b"",
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        handler: Callable[[Any, dict[str, str], bytes], None] | None = None,
    ) -> None:
        if not path.startswith("/"):
            path = "/" + path
        with self._lock:
            self._routes[path] = {
                "status": status,
                "body": body,
                "headers": headers or {},
                "handler": handler,
            }

    def clear_requests(self) -> None:
        with self._lock:
            self.requests_log.clear()

    def get_requests(self, path_prefix: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if path_prefix is None:
                return list(self.requests_log)
            return [r for r in self.requests_log if r["path"].startswith(path_prefix)]

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class CanonicalClient:
    """CANONICAL_V1 HMAC-SHA256 HTTP client using urllib.request."""

    _cursor_lock = threading.Lock()
    _shared_ts_cursors: dict[tuple[str, str], int] = {}

    def __init__(self, base_url: str, api_key: str, signing_secret: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.signing_secret = signing_secret
        self._opener = _LOCAL_OPENER

    def sign_headers(
        self,
        method: str,
        target_uri: str,
        raw_body: bytes = b"",
        *,
        timestamp: str | None = None,
    ) -> dict[str, str]:
        if timestamp is None:
            key = (self.base_url, self.api_key)
            floor_ts = int(time.time()) - 200
            with CanonicalClient._cursor_lock:
                prev = CanonicalClient._shared_ts_cursors.get(key, floor_ts)
                next_ts = max(prev + 1, floor_ts)
                CanonicalClient._shared_ts_cursors[key] = next_ts
            ts = str(next_ts)
        else:
            ts = timestamp
        msg = f"{method.upper()}\n{target_uri}\n{ts}\n".encode("utf-8") + raw_body
        sig = "sha256=" + hmac.new(
            self.signing_secret.encode("utf-8"), msg, hashlib.sha256
        ).hexdigest()
        return {
            "X-API-Key": self.api_key,
            "X-Timestamp": ts,
            "X-Signature-256": sig,
        }

    def request(
        self,
        method: str,
        path_and_query: str,
        json_body: Any = None,
        *,
        raw_body: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
        signed: bool = True,
        timestamp: str | None = None,
        sign_target_override: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        if raw_body is not None:
            body_bytes = raw_body
        elif json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
        else:
            body_bytes = b""

        headers: dict[str, str] = {}
        if json_body is not None or raw_body is not None:
            headers["Content-Type"] = "application/json"
        if signed:
            sign_uri = sign_target_override if sign_target_override is not None else path_and_query
            headers.update(
                self.sign_headers(method, sign_uri, body_bytes, timestamp=timestamp)
            )
        if extra_headers:
            headers.update(extra_headers)

        req = urllib.request.Request(
            f"{self.base_url}{path_and_query}",
            data=body_bytes if method.upper() in ("POST", "PUT", "PATCH") else None,
            method=method.upper(),
            headers=headers,
        )
        try:
            with self._opener.open(req, timeout=20) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()

    def json(
        self,
        method: str,
        path_and_query: str,
        json_body: Any = None,
        *,
        expected_status: int | tuple[int, ...] = (200, 201),
    ) -> Any:
        status, _, data = self.request(method, path_and_query, json_body=json_body)
        expected = (expected_status,) if isinstance(expected_status, int) else expected_status
        if status not in expected:
            raise AssertionError(
                f"{method} {path_and_query} expected {expected}, got {status}: {data.decode('utf-8', 'replace')}"
            )
        if not data:
            return None
        return json.loads(data.decode("utf-8"))


class DaemonInstance:
    """Manages an isolated ephemeral simply_fw_rules_manager daemon."""

    def __init__(
        self,
        bin_path: Path,
        *,
        workdir: Path | None = None,
        mock_server_url: str | None = None,
        extra_env: dict[str, str] | None = None,
        encryption_key: str | None = None,
        master_api_key: str | None = None,
        master_signing_secret: str | None = None,
    ) -> None:
        self.bin_path = bin_path
        self._owns_workdir = workdir is None
        self.workdir = workdir or Path(tempfile.mkdtemp(prefix="blackbox_fw_"))
        self.db_path = self.workdir / "db.sqlite"
        self.output_dir = self.workdir / "etc_firewall"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.encryption_key = encryption_key or hashlib.sha256(b"blackbox-fw-key").hexdigest()
        self.master_api_key = master_api_key or hashlib.sha256(b"blackbox-fw-master-key").hexdigest()
        self.master_signing_secret = (
            master_signing_secret or hashlib.sha256(b"blackbox-fw-master-sec").hexdigest()
        )
        self.mock_server_url = mock_server_url or "http://127.0.0.1:9"
        self.extra_env = extra_env or {}
        self.proc: subprocess.Popen[str] | None = None
        self.port: int | None = None
        self.base_url: str = ""
        self.logs: list[str] = []
        self._client: CanonicalClient | None = None

    def start(self, wait_ready: bool = True) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            allocated_port = int(s.getsockname()[1])

        env = os.environ.copy()
        env["BIND_HOST"] = "127.0.0.1"
        env["HOST"] = "127.0.0.1"
        env["PORT"] = str(allocated_port)
        env["DATABASE_URL"] = f"sqlite://{self.db_path}?mode=rwc"
        env["FW_ENCRYPTION_KEY"] = self.encryption_key
        env["FW_OUTPUT_DIR"] = str(self.output_dir)
        env["FW_TOOLS_PATH"] = str(REPO_ROOT / "scripts_etc" / "firewall.tools")
        env["DOCKER_ENDPOINT"] = self.mock_server_url
        env["INITIAL_MASTER_KEY"] = self.master_api_key
        env["INITIAL_MASTER_SIGNING_SECRET"] = self.master_signing_secret
        env["RUST_LOG"] = "info"
        env.update(self.extra_env)

        self.proc = subprocess.Popen(
            [str(self.bin_path)],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        assert self.proc.stdout is not None
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                if self.proc.poll() is not None:
                    raise RuntimeError(
                        f"Daemon exited early ({self.proc.returncode}):\n" + "".join(self.logs)
                    )
                time.sleep(0.02)
                continue
            self.logs.append(line)
            m = re.search(r"listening on http://127\.0\.0\.1:(\d+)", line)
            if m:
                self.port = int(m.group(1))
                self.base_url = f"http://127.0.0.1:{self.port}"
                break
        if self.port is None:
            raise RuntimeError("Timed out waiting for daemon listen port:\n" + "".join(self.logs))

        def _drain() -> None:
            assert self.proc is not None and self.proc.stdout is not None
            for ln in self.proc.stdout:
                self.logs.append(ln)

        threading.Thread(target=_drain, daemon=True).start()

        if wait_ready:
            ready_deadline = time.monotonic() + 10.0
            last_ready_err: Exception | None = None
            while time.monotonic() < ready_deadline:
                if self.proc.poll() is not None:
                    raise RuntimeError(
                        f"Daemon exited before becoming ready ({self.proc.returncode}):\n"
                        + "".join(self.logs)
                    )
                try:
                    with _LOCAL_OPENER.open(f"{self.base_url}/ready", timeout=2) as resp:
                        if resp.status == 200:
                            break
                except Exception as exc:
                    last_ready_err = exc
                    time.sleep(0.05)
            else:
                raise RuntimeError(f"Daemon /ready did not return 200: {last_ready_err}")

    def client(self) -> CanonicalClient:
        if self._client is None or self._client.base_url != self.base_url:
            self._client = CanonicalClient(
                self.base_url, self.master_api_key, self.master_signing_secret
            )
        return self._client

    def stop(self, cleanup: bool = True) -> None:
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
            self.proc = None
        if cleanup and self._owns_workdir:
            shutil.rmtree(self.workdir, ignore_errors=True)


CTX: dict[str, Any] = {}


class BlackboxTestResult(unittest.TestResult):
    """Collects per-test timing, status, and REQ-XXX tags."""

    def __init__(self) -> None:
        super().__init__()
        self.records: list[dict[str, Any]] = []
        self._starts: dict[str, float] = {}

    def startTest(self, test: unittest.TestCase) -> None:
        super().startTest(test)
        self._starts[test.id()] = time.monotonic()

    def _finish(self, test: unittest.TestCase, status: str, detail: str | None = None) -> None:
        elapsed_ms = round((time.monotonic() - self._starts.get(test.id(), time.monotonic())) * 1000, 2)
        method_name = getattr(test, "_testMethodName", None)
        method = getattr(test, method_name, None) if method_name else None
        tags = list(getattr(method, "TAGS", getattr(test, "TAGS", ())))
        self.records.append(
            {
                "test": test.id(),
                "status": status,
                "elapsed_ms": elapsed_ms,
                "reqs": tags,
                "detail": detail,
            }
        )

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self._finish(test, "PASS")

    def addFailure(self, test: unittest.TestCase, err: Any) -> None:
        super().addFailure(test, err)
        self._finish(test, "FAIL", self._exc_info_to_string(err, test))

    def addError(self, test: unittest.TestCase, err: Any) -> None:
        super().addError(test, err)
        self._finish(test, "ERROR", self._exc_info_to_string(err, test))

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self._finish(test, "SKIP", reason)


def resolve_binary(build: bool) -> Path:
    env_bin = os.environ.get("SIMPLY_FW_RULES_MANAGER_BIN")
    if env_bin:
        p = Path(env_bin)
        if not p.is_file():
            raise FileNotFoundError(f"SIMPLY_FW_RULES_MANAGER_BIN does not exist: {p}")
        return p
    if build or not DEFAULT_BIN.is_file():
        subprocess.run(
            ["cargo", "build", "--bin", "simply_fw_rules_manager"],
            cwd=str(REPO_ROOT),
            check=True,
        )
    return DEFAULT_BIN


def configure_default_mocks(mock: SyntheticMockServer) -> None:
    """Seed mock Docker Engine and Hook Executor routes for black-box tests."""
    mock.set_route(
        "/containers/json",
        [
            {
                "Id": "cid-active-dns",
                "Names": ["/simply_dns_list"],
                "State": "running",
                "Status": "Up 1 hour",
                "NetworkSettings": {
                    "Networks": {
                        "ext": {
                            "IPAddress": "203.0.113.19",
                            "GlobalIPv6Address": "2001:db8:2::19",
                        }
                    }
                },
                "Ports": [{"PrivatePort": 3005, "Type": "tcp"}],
            },
            {
                "Id": "cid-stopped-app",
                "Names": ["/stopped_service"],
                "State": "exited",
                "Status": "Exited (0) 2 hours ago",
                "NetworkSettings": {
                    "Networks": {"isolate": {"IPAddress": "198.51.100.99", "GlobalIPv6Address": ""}}
                },
                "Ports": [],
            },
        ],
    )
    mock.set_route(
        "/networks",
        [
            {
                "Name": "isolate",
                "Id": "net-isolate",
                "Driver": "bridge",
                "IPAM": {"Config": [{"Subnet": "198.51.100.0/24"}]},
            },
            {
                "Name": "ext",
                "Id": "net-ext",
                "Driver": "bridge",
                "IPAM": {"Config": [{"Subnet": "203.0.113.0/24"}]},
            },
        ],
    )
    mock.set_route(
        "/api/hooks/firewall-reload/execute",
        {"status": "SUCCESS", "exit_code": 0, "stdout": "reloaded ok", "stderr": ""},
    )
    mock.set_route(
        "/api/hooks/docker-update-containers/execute",
        {"status": "SUCCESS", "exit_code": 0, "stdout": "containers updated", "stderr": ""},
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run black-box STDD suite for simply_fw_rules_manager")
    parser.add_argument("--build", action="store_true", help="Rebuild binary before running")
    parser.add_argument("--report-json", type=str, default=None, help="Write JSON test report")
    parser.add_argument("-k", "--pattern", type=str, default=None, help="Filter test names")
    args = parser.parse_args(argv)

    sys.modules.setdefault("run_blackbox", sys.modules[__name__])
    bin_path = resolve_binary(args.build)
    mock = SyntheticMockServer()
    daemon: DaemonInstance | None = None
    try:
        configure_default_mocks(mock)
        daemon = DaemonInstance(bin_path, mock_server_url=mock.url())
        daemon.start(wait_ready=True)
        CTX["bin_path"] = bin_path
        CTX["daemon"] = daemon
        CTX["mock"] = mock

        bb_dir = Path(__file__).resolve().parent
        sys.path.insert(0, str(bb_dir))
        loader = unittest.TestLoader()
        discovered = loader.discover(str(bb_dir), pattern="test_*.py", top_level_dir=str(bb_dir))

        def _collect_tests(ts: unittest.TestSuite | unittest.TestCase) -> list[unittest.TestCase]:
            items: list[unittest.TestCase] = []
            if isinstance(ts, unittest.TestSuite):
                for sub in ts:
                    items.extend(_collect_tests(sub))
            else:
                items.append(ts)
            return items

        suite = unittest.TestSuite()
        for t in _collect_tests(discovered):
            if not args.pattern or args.pattern in t.id():
                suite.addTest(t)

        result = BlackboxTestResult()
        suite.run(result)
    finally:
        if daemon is not None:
            daemon.stop(cleanup=True)
        mock.close()

    passed = sum(1 for r in result.records if r["status"] == "PASS")
    failed = sum(1 for r in result.records if r["status"] in ("FAIL", "ERROR"))
    skipped = sum(1 for r in result.records if r["status"] == "SKIP")
    covered_reqs = sorted({req for r in result.records if r["status"] == "PASS" for req in r["reqs"]})

    for r in result.records:
        tag_s = ",".join(r["reqs"]) if r["reqs"] else "UNTAGGED"
        print(f"[{r['status']}] {r['test']} ({r['elapsed_ms']}ms) [{tag_s}]")
        if r["detail"]:
            print(r["detail"])

    missing_reqs = [req for req in ALL_REQS if req not in covered_reqs]
    print(
        f"\nSummary: total={len(result.records)} passed={passed} failed={failed} skipped={skipped} "
        f"reqs={len(covered_reqs)}/{len(ALL_REQS)}"
    )
    if missing_reqs:
        print(f"Missing REQs: {missing_reqs}")

    if args.report_json:
        report = {
            "total": len(result.records),
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "covered_reqs": covered_reqs,
            "missing_reqs": missing_reqs,
            "tests": result.records,
        }
        Path(args.report_json).write_text(json.dumps(report, indent=2), encoding="utf-8")

    ok = failed == 0 and skipped == 0 and len(result.records) > 0 and (args.pattern is not None or not missing_reqs)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
