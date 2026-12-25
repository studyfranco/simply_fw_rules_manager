"""Strictly black-box HTTP API acceptance tests derived from docs/specs/FEATURES.md."""

from __future__ import annotations

import json
import time
import unittest
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from run_blackbox import CTX, CanonicalClient, REPO_ROOT


def req(*req_ids: str) -> Callable[[Any], Any]:
    def _dec(fn: Any) -> Any:
        existing = tuple(getattr(fn, "TAGS", ()))
        fn.TAGS = tuple(dict.fromkeys(existing + req_ids))
        return fn

    return _dec


class ApiBlackboxTests(unittest.TestCase):
    """Black-box acceptance tests for REQ-001 through REQ-016."""

    @req("REQ-001")
    def test_health_and_readiness_probes(self) -> None:
        base = CTX["daemon"].base_url
        for path in ("/health", "/healthz"):
            with urllib.request.urlopen(f"{base}{path}", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body.get("status"), "ok")
        for path in ("/ready", "/readyz"):
            with urllib.request.urlopen(f"{base}{path}", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body.get("status"), "ready")

    @req("REQ-002")
    def test_canonical_auth_replay_strict_json_and_skew(self) -> None:
        client: CanonicalClient = CTX["daemon"].client()

        status, _, _ = client.request("GET", "/api/auth/me", signed=False)
        self.assertEqual(status, 401)

        stale_ts = str(int(time.time()) - 400)
        status, _, _ = client.request("GET", "/api/auth/me", timestamp=stale_ts)
        self.assertEqual(status, 401)

        fixed_ts = str(int(time.time()))
        headers = client.sign_headers("GET", "/api/auth/me", b"", timestamp=fixed_ts)
        s1, _, _ = client.request("GET", "/api/auth/me", signed=False, extra_headers=headers)
        self.assertEqual(s1, 200)
        s2, _, _ = client.request("GET", "/api/auth/me", signed=False, extra_headers=headers)
        self.assertEqual(s2, 401)

        status, _, body = client.request(
            "POST",
            "/api/keys",
            json_body={"name": "bb-unknown", "unexpected_field": True},
        )
        self.assertIn(status, (400, 422), body.decode("utf-8", "replace"))

    @req("REQ-003", "REQ-004")
    def test_rbac_403_before_404_and_key_lifecycle(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        keys = master.json("GET", "/api/keys", expected_status=200)
        master_row = next(k for k in keys if k["is_master"])

        status, _, _ = master.request("DELETE", f"/api/keys/{master_row['id']}")
        self.assertEqual(status, 403)

        daughter_created = master.json(
            "POST",
            "/api/keys",
            {
                "name": "bb-scoped-settings",
                "can_manage_settings": True,
                "bound_ips": "127.0.0.1/32,198.51.100.0/24",
            },
            expected_status=201,
        )
        daughter_id = daughter_created["id"]
        daughter = CanonicalClient(
            master.base_url,
            daughter_created["raw_key"],
            daughter_created["signing_secret"],
        )
        try:
            me = daughter.json("GET", "/api/auth/me", expected_status=200)
            self.assertFalse(me["is_master"])
            self.assertTrue(me["can_manage_settings"])

            # Missing blocklist scope must return 403 even on unknown UUID (403 before 404).
            missing_uuid = "00000000-0000-0000-0000-000000000000"
            for m, path in (
                ("DELETE", f"/api/firewall/blocklists/{missing_uuid}"),
                ("GET", "/api/audit"),
                ("GET", "/api/system/settings"),
                ("POST", "/api/firewall/generate"),
            ):
                s, _, _ = daughter.request(m, path)
                self.assertEqual(s, 403, f"expected 403 for {m} {path}, got {s}")

            rotated = master.json("POST", f"/api/keys/{daughter_id}/rotate", expected_status=200)
            self.assertIn("raw_key", rotated)
            s_old, _, _ = daughter.request("GET", "/api/auth/me")
            self.assertEqual(s_old, 401)

            daughter_rot = CanonicalClient(
                master.base_url, rotated["raw_key"], daughter_created["signing_secret"]
            )
            rot_sec = master.json(
                "POST", f"/api/keys/{daughter_id}/rotate-secret", expected_status=200
            )
            self.assertIn("signing_secret", rot_sec)
            s_old_sec, _, _ = daughter_rot.request("GET", "/api/auth/me")
            self.assertEqual(s_old_sec, 401)
        finally:
            master.json("DELETE", f"/api/keys/{daughter_id}", expected_status=(200, 204))

    @req("REQ-005")
    def test_firewall_settings_and_hook_secret_sealing(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        mock_url = CTX["mock"].url()
        initial = master.json("GET", "/api/firewall/settings", expected_status=200)

        updated = master.json(
            "PUT",
            "/api/firewall/settings",
            {
                "main_inter": initial["main_inter"],
                "ip_autor": ["192.0.2.10", "2001:db8::10"],
                "country_open_port": "FR",
                "hook_executor_url": mock_url,
                "hook_executor_api_key": "0" * 64,
                "hook_executor_signing_secret": "1" * 64,
                "hook_reload_name": "firewall-reload",
                "hook_update_containers_name": "docker-update-containers",
            },
            expected_status=200,
        )
        self.assertTrue(updated["has_hook_api_key"])
        self.assertTrue(updated["has_hook_signing_secret"])
        self.assertNotIn("hook_executor_signing_secret", updated)
        self.assertIn("192.0.2.10", updated["ip_autor"])

        bad_status, _, _ = master.request(
            "PUT",
            "/api/firewall/settings",
            json_body={"ip_autor": ["not-an-ip!!"]},
        )
        self.assertIn(bad_status, (400, 422))

    @req("REQ-006", "REQ-007", "REQ-008")
    def test_zones_docker_rules_and_discovery(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        disc = master.json("GET", "/api/docker/discovery", expected_status=200)
        names = {c["name"] for c in disc.get("containers", [])}
        self.assertIn("simply_dns_list", names)
        self.assertIn("stopped_service", names)

        z_active = master.json(
            "POST",
            "/api/firewall/zones",
            {
                "zone": "local",
                "rule_kind": "DockerTCP",
                "value": "3006,ext,simply_dns_list,3005",
                "enabled": True,
                "comment": "bb dns_list",
                "sort_order": 50,
            },
            expected_status=201,
        )
        z_stopped = master.json(
            "POST",
            "/api/firewall/zones",
            {
                "zone": "local",
                "rule_kind": "DockerTCP",
                "value": "3999,isolate,stopped_service,3999",
                "enabled": True,
                "comment": "bb stopped",
                "sort_order": 51,
            },
            expected_status=201,
        )
        dr = master.json(
            "POST",
            "/api/firewall/docker-rules",
            {
                "source_container": "simply_dns_list",
                "destination_container": "stopped_service",
                "network_name": "ext",
                "proto": "tcp",
                "ports": "3005",
                "enabled": True,
                "comment": "bb docker rule",
                "sort_order": 40,
            },
            expected_status=201,
        )
        try:
            zones = master.json("GET", "/api/firewall/zones", expected_status=200)
            z_map = {item["id"]: item for item in zones}
            self.assertEqual(z_map[z_active["id"]]["container_status"], "running")

            master.json(
                "PUT",
                f"/api/firewall/docker-rules/{dr['id']}",
                {
                    "source_container": "simply_dns_list",
                    "destination_container": "stopped_service",
                    "network_name": "ext",
                    "proto": "tcp",
                    "ports": "3005;3006",
                    "enabled": False,
                    "comment": "bb updated",
                    "sort_order": 41,
                },
                expected_status=200,
            )
            dk_rules = master.json("GET", "/api/firewall/docker-rules", expected_status=200)
            self.assertTrue(any(r["id"] == dr["id"] and not r["enabled"] for r in dk_rules))
        finally:
            master.json("DELETE", f"/api/firewall/zones/{z_active['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/firewall/zones/{z_stopped['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/firewall/docker-rules/{dr['id']}", expected_status=(200, 204))

        # REQ-006: ip_autor accepts DnatPortTCP/DockerTCP and rejects OpenPorts*/RedirectPort*
        z_ip_dnat = master.json(
            "POST",
            "/api/firewall/zones",
            {
                "zone": "ip_autor",
                "rule_kind": "DnatPortTCP",
                "value": "443,lan0,192.0.2.25,,8443",
                "enabled": True,
                "comment": "bb ip_autor dnat",
                "sort_order": 52,
            },
            expected_status=201,
        )
        z_ip_docker = master.json(
            "POST",
            "/api/firewall/zones",
            {
                "zone": "ip_autor",
                "rule_kind": "DockerTCP",
                "value": "8443,ext,simply_dns_list,3005",
                "enabled": True,
                "comment": "bb ip_autor docker",
                "sort_order": 53,
            },
            expected_status=201,
        )
        try:
            for bad_kind, bad_val in (
                ("OpenPortsTCP", "22"),
                ("RedirectPortTCP", "80,8080"),
            ):
                bad_status, _, _ = master.request(
                    "POST",
                    "/api/firewall/zones",
                    json_body={
                        "zone": "ip_autor",
                        "rule_kind": bad_kind,
                        "value": bad_val,
                        "enabled": True,
                        "comment": f"bb reject {bad_kind}",
                        "sort_order": 54,
                    },
                )
                self.assertIn(bad_status, (400, 422), f"ip_autor should reject {bad_kind}")
        finally:
            master.json("DELETE", f"/api/firewall/zones/{z_ip_dnat['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/firewall/zones/{z_ip_docker['id']}", expected_status=(200, 204))

    @req("REQ-009")
    def test_special_rules_3_stage_validation_and_tools(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        tools = master.json("GET", "/api/firewall/tools-functions", expected_status=200)
        self.assertGreater(len(tools), 0)

        current = master.json("GET", "/api/firewall/special-rules", expected_status=200)
        original_script = current["script_content"]

        bad_syntax = master.json(
            "POST",
            "/api/firewall/special-rules/validate",
            {"script_content": "if [ 1 -eq 1 ; then\n", "allow_warnings": True},
            expected_status=200,
        )
        self.assertFalse(bad_syntax["valid"])

        s_bad, _, _ = master.request(
            "PUT",
            "/api/firewall/special-rules",
            json_body={"script_content": "echo \"$UNDEFINED_CHAIN_VAR_XYZ\"\n", "allow_warnings": True},
        )
        self.assertEqual(s_bad, 422)

        valid_script = "#!/bin/bash\nMY_SAFE_PORT=\"443\"\n_dummy=\"$MY_SAFE_PORT\"\necho \"$_dummy\"\n"
        saved = master.json(
            "PUT",
            "/api/firewall/special-rules",
            {"script_content": valid_script, "allow_warnings": True},
            expected_status=200,
        )
        self.assertEqual(saved["script_content"], valid_script)
        # Restore baseline script
        master.json(
            "PUT",
            "/api/firewall/special-rules",
            {"script_content": original_script, "allow_warnings": True},
            expected_status=200,
        )

    @req("REQ-010")
    def test_blocklists_crud_and_ssrf_rejection(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        created = master.json(
            "POST",
            "/api/firewall/blocklists",
            {
                "name": "bb_exporter_feed",
                "url": "https://exporter.example.test/feed/v1/tok/list.txt",
                "enabled": True,
                "description": "Black-box test feed",
                "sort_order": 5,
            },
            expected_status=201,
        )
        bl_id = created["id"]
        try:
            overview = master.json("GET", "/api/firewall/blocklists", expected_status=200)
            self.assertIn("https://exporter.example.test/feed/v1/tok/list.txt", overview["script_preview"])

            master.json(
                "PUT",
                f"/api/firewall/blocklists/{bl_id}",
                {
                    "name": "bb_exporter_feed",
                    "url": "https://exporter.example.test/feed/v1/tok2/list.txt",
                    "enabled": True,
                    "description": "Updated",
                    "sort_order": 6,
                },
                expected_status=200,
            )

            for restricted_url in (
                "http://127.0.0.1:9999/list.txt",
                "http://169.254.169.254/latest/meta-data/",
            ):
                ssrf_status, _, _ = master.request(
                    "POST",
                    "/api/firewall/blocklists",
                    json_body={
                        "name": "bb_ssrf_probe",
                        "url": restricted_url,
                        "enabled": False,
                        "sort_order": 99,
                    },
                )
                self.assertIn(ssrf_status, (400, 403, 422))
        finally:
            master.json("DELETE", f"/api/firewall/blocklists/{bl_id}", expected_status=(200, 204))

    @req("REQ-011", "REQ-012", "REQ-013", "REQ-014")
    def test_preview_generate_import_and_hook_execution(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        mock_url = CTX["mock"].url()
        master.json(
            "PUT",
            "/api/firewall/settings",
            {
                "docker_endpoint": mock_url,
                "hook_executor_url": mock_url,
                "hook_executor_api_key": "2" * 64,
                "hook_executor_signing_secret": "3" * 64,
                "hook_reload_name": "firewall-reload",
                "hook_update_containers_name": "docker-update-containers",
            },
            expected_status=200,
        )

        # Path traversal must fail closed on import
        s_trav, _, _ = master.request(
            "POST", "/api/firewall/import", json_body={"source_dir": "../../etc"}
        )
        self.assertIn(s_trav, (400, 403))

        # Active vs stopped filtering in preview
        z_run = master.json(
            "POST",
            "/api/firewall/zones",
            {
                "zone": "local",
                "rule_kind": "DockerTCP",
                "value": "3006,ext,simply_dns_list,3005",
                "enabled": True,
                "sort_order": 10,
            },
            expected_status=201,
        )
        z_stop = master.json(
            "POST",
            "/api/firewall/zones",
            {
                "zone": "local",
                "rule_kind": "DockerTCP",
                "value": "3998,isolate,stopped_service,3998",
                "enabled": True,
                "sort_order": 11,
            },
            expected_status=201,
        )
        try:
            preview = master.json("GET", "/api/firewall/preview", expected_status=200)
            self.assertIn("3006,ext,simply_dns_list,3005", preview["firewall_settings"])
            self.assertNotIn("stopped_service", preview["firewall_settings"])
            self.assertGreaterEqual(preview["skipped_zone_rules"], 1)

            gen = master.json("POST", "/api/firewall/generate", expected_status=200)
            self.assertEqual(len(gen["files_written"]), 3)
            out_dir = Path(CTX["daemon"].output_dir)
            for fname in ("firewall.settings", "firewall.rules.special", "firewall.get.list"):
                self.assertTrue((out_dir / fname).is_file())

            CTX["mock"].clear_requests()
            rel = master.json("POST", "/api/firewall/reload", expected_status=200)
            self.assertEqual(rel["status_code"], 200)

            gnr = master.json("POST", "/api/firewall/generate-and-reload", expected_status=200)
            self.assertEqual(gnr["hook_result"]["status_code"], 200)

            upd = master.json("POST", "/api/firewall/update-containers", expected_status=200)
            self.assertEqual(upd["status_code"], 200)

            hook_reqs = CTX["mock"].get_requests("/api/hooks/")
            self.assertGreaterEqual(len(hook_reqs), 3)
            self.assertTrue(all("x-signature-256" in r["headers"] for r in hook_reqs))
        finally:
            master.json("DELETE", f"/api/firewall/zones/{z_run['id']}", expected_status=(200, 204, 404))
            master.json("DELETE", f"/api/firewall/zones/{z_stop['id']}", expected_status=(200, 204, 404))

        imp = master.json("POST", "/api/firewall/import", {}, expected_status=200)
        self.assertGreaterEqual(imp["zone_rules_imported"], 1)

    @req("REQ-015", "REQ-016")
    def test_system_settings_and_audit_inclusive_until(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        sys_info = master.json("GET", "/api/system/settings", expected_status=200)
        self.assertIn("zone_rules_count", sys_info)
        self.assertIn("api_key_count", sys_info)
        sys_alias = master.json("GET", "/api/settings", expected_status=200)
        self.assertEqual(sys_info["zone_rules_count"], sys_alias["zone_rules_count"])

        # Create + delete sub-key to test denormalized audit attribution & exact until <= match
        sub = master.json("POST", "/api/keys", {"name": "bb-audit-ephemeral"}, expected_status=201)
        master.json("DELETE", f"/api/keys/{sub['id']}", expected_status=(200, 204))

        logs = master.json("GET", "/api/audit?action=CREATE_KEY&limit=20", expected_status=200)
        match = next(row for row in logs if row["api_key_name"] == master.json("GET", "/api/auth/me")["name"])
        exact_ts = match["timestamp"]
        encoded_ts = urllib.parse.quote(exact_ts, safe="")
        inclusive = master.json(
            "GET",
            f"/api/audit-logs?action=CREATE_KEY&since={encoded_ts}&until={encoded_ts}",
            expected_status=200,
        )
        self.assertTrue(any(r["id"] == match["id"] for r in inclusive))

    @req("REQ-015")
    def test_system_settings_backend_effective_config_and_redaction(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        initial = master.json("GET", "/api/firewall/settings", expected_status=200)
        custom_out = Path(CTX["daemon"].output_dir) / "custom_fw_out"
        custom_out.mkdir(parents=True, exist_ok=True)

        scoped = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-sys-non-master", "can_manage_settings": True},
            expected_status=201,
        )
        scoped_client = CanonicalClient(
            master.base_url, scoped["raw_key"], scoped["signing_secret"]
        )
        try:
            for endpoint in ("/api/system/settings", "/api/settings"):
                s_forbidden, _, _ = scoped_client.request("GET", endpoint)
                self.assertEqual(s_forbidden, 403, f"expected 403 for non-master on {endpoint}")

            master.json(
                "PUT",
                "/api/firewall/settings",
                {
                    "output_dir": str(custom_out),
                    "hook_executor_url": "https://hook.example.test/hooks",
                },
                expected_status=200,
            )

            sys_info = master.json("GET", "/api/system/settings", expected_status=200)
            sys_alias = master.json("GET", "/api/settings", expected_status=200)
            self.assertEqual(sys_info.get("database_backend"), "sqlite")
            self.assertEqual(sys_alias.get("database_backend"), "sqlite")
            self.assertEqual(sys_info.get("output_dir"), str(custom_out))
            self.assertEqual(sys_info.get("hook_executor_url"), "https://hook.example.test/hooks")

            # Blank persisted settings must fall back cleanly to env/default values
            # and redact any credentials present in HOOK_EXECUTOR_URL env.
            master.json(
                "PUT",
                "/api/firewall/settings",
                {
                    "output_dir": "   ",
                    "hook_executor_url": "",
                },
                expected_status=200,
            )
            fallback_info = master.json("GET", "/api/system/settings", expected_status=200)
            self.assertEqual(fallback_info.get("output_dir"), str(CTX["daemon"].output_dir))

            from run_blackbox import DaemonInstance

            env_daemon = DaemonInstance(
                CTX["bin_path"],
                mock_server_url=CTX["mock"].url(),
                extra_env={"HOOK_EXECUTOR_URL": "https://hookuser:s3cr3tpass@hook.example.test/hooks"},
            )
            env_daemon.start(wait_ready=True)
            try:
                env_sys = env_daemon.client().json("GET", "/api/system/settings", expected_status=200)
                self.assertEqual(env_sys.get("database_backend"), "sqlite")
                self.assertEqual(env_sys.get("output_dir"), str(env_daemon.output_dir))
                redacted_hook = env_sys.get("hook_executor_url")
                self.assertIsInstance(redacted_hook, str)
                assert isinstance(redacted_hook, str)
                self.assertIn("hook.example.test", redacted_hook)
                self.assertIn("***@", redacted_hook)
                self.assertNotIn("s3cr3tpass", redacted_hook)
                self.assertNotIn("hookuser", redacted_hook)
            finally:
                env_daemon.stop(cleanup=True)
        finally:
            master.json(
                "PUT",
                "/api/firewall/settings",
                {
                    "output_dir": initial.get("output_dir") or str(CTX["daemon"].output_dir),
                    "hook_executor_url": initial.get("hook_executor_url") or "",
                },
                expected_status=200,
            )
            master.json("DELETE", f"/api/keys/{scoped['id']}", expected_status=(200, 204))

    @req("REQ-010")
    def test_blocklist_test_endpoint_rbac_and_fail_closed(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        created = master.json(
            "POST",
            "/api/firewall/blocklists",
            {
                "name": "bb_test_fail_closed",
                "url": "https://exporter.example.test/feed/v1/tok/list.txt",
                "enabled": True,
                "sort_order": 77,
            },
            expected_status=201,
        )
        scoped = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-bl-no-perm", "can_manage_settings": True},
            expected_status=201,
        )
        scoped_client = CanonicalClient(
            master.base_url, scoped["raw_key"], scoped["signing_secret"]
        )
        try:
            missing_uuid = "00000000-0000-0000-0000-000000000000"
            for target in (
                f"/api/firewall/blocklists/{created['id']}/test",
                f"/api/firewall/blocklists/{missing_uuid}/test",
            ):
                s_forb, _, _ = scoped_client.request("POST", target, json_body={})
                self.assertEqual(s_forb, 403)

            s_test, _, _ = master.request(
                "POST", f"/api/firewall/blocklists/{created['id']}/test", json_body={}
            )
            self.assertIn(s_test, (400, 422, 502, 504))
        finally:
            master.json("DELETE", f"/api/firewall/blocklists/{created['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/keys/{scoped['id']}", expected_status=(200, 204))
