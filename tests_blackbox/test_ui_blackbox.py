"""Strictly black-box browser UI acceptance tests using headless Chromium CDP."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import unittest
import uuid
from collections.abc import Iterator
from typing import Any, Callable

from cdp_helper import HeadlessChromium
from run_blackbox import CTX, CanonicalClient, DaemonInstance


def req(*req_ids: str) -> Callable[[Any], Any]:
    def _dec(fn: Any) -> Any:
        existing = tuple(getattr(fn, "TAGS", ()))
        fn.TAGS = tuple(dict.fromkeys(existing + req_ids))
        return fn

    return _dec


@contextmanager
def _isolated_daemon() -> Iterator[DaemonInstance]:
    """Spin up an isolated daemon with a fresh ReplayGuard and unique Master key."""
    salt = uuid.uuid4().hex
    daemon = DaemonInstance(
        CTX["bin_path"],
        mock_server_url=CTX["mock"].url(),
        master_api_key=hashlib.sha256(f"bb-ui-master-key-{salt}".encode("utf-8")).hexdigest(),
        master_signing_secret=hashlib.sha256(f"bb-ui-master-sec-{salt}".encode("utf-8")).hexdigest(),
    )
    daemon.start(wait_ready=True)
    try:
        yield daemon
    finally:
        daemon.stop(cleanup=True)


class UiBlackboxTests(unittest.TestCase):
    """Black-box acceptance tests for REQ-017 and REQ-018."""

    @req("REQ-017")
    def test_webui_login_subpath_and_identity_pill(self) -> None:
        daemon = CTX["daemon"]
        master: CanonicalClient = daemon.client()
        daughter = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-ui-daughter", "can_manage_settings": True},
            expected_status=201,
        )
        try:
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(daemon.base_url + "/")

                # Bad credentials show #login-error
                page.evaluate(
                    """(() => {
                        document.getElementById('login-api-key').value = 'bad';
                        document.getElementById('login-signing-secret').value = 'bad';
                        document.getElementById('login-form').requestSubmit();
                    })()"""
                )
                page.wait_for("!document.getElementById('login-error').classList.contains('hidden')")

                # Daughter login hides Master tabs & Deploy button, shows .identity-pill
                page.evaluate(
                    f"""(() => {{
                        document.getElementById('login-api-key').value = {json.dumps(daughter['raw_key'])};
                        document.getElementById('login-signing-secret').value = {json.dumps(daughter['signing_secret'])};
                        document.getElementById('login-api-base').value = '/api';
                        document.getElementById('login-form').requestSubmit();
                    }})()"""
                )
                page.wait_for("!document.getElementById('dashboard-container').classList.contains('hidden')")

                pill_ok = page.evaluate(
                    """(() => {
                        const p = document.getElementById('current-key-tier');
                        return p && p.classList.contains('identity-pill')
                            && p.textContent.includes('DAUGHTER')
                            && document.getElementById('audit-tab-btn').classList.contains('hidden')
                            && document.getElementById('system-settings-tab-btn').classList.contains('hidden')
                            && document.getElementById('keys-tab-btn').classList.contains('hidden');
                    })()"""
                )
                self.assertTrue(pill_ok, "Daughter login UI invariants failed")
                self.assertEqual(page.page_errors, [])
        finally:
            master.json("DELETE", f"/api/keys/{daughter['id']}", expected_status=(200, 204))

    @req("REQ-018")
    def test_webui_tabs_modals_breeze_parity_and_responsive_viewports(self) -> None:
        with _isolated_daemon() as daemon, HeadlessChromium() as page:
            page.set_viewport(1440, 900)
            page.goto(daemon.base_url + "/")

            page.evaluate(
                f"""(() => {{
                    document.getElementById('login-api-key').value = {json.dumps(daemon.master_api_key)};
                    document.getElementById('login-signing-secret').value = {json.dumps(daemon.master_signing_secret)};
                    document.getElementById('login-form').requestSubmit();
                }})()"""
            )
            page.wait_for("!document.getElementById('dashboard-container').classList.contains('hidden')")

            header_ok = page.evaluate(
                """(() => {
                    const p = document.getElementById('current-key-tier');
                    return p && p.classList.contains('identity-pill-master')
                        && p.textContent.includes('MASTER')
                        && !document.getElementById('audit-tab-btn').classList.contains('hidden')
                        && !document.getElementById('system-settings-tab-btn').classList.contains('hidden');
                })()"""
            )
            self.assertTrue(header_ok, "Master header pill/tabs check failed")

            # Walk all tabs cleanly and verify no console/page errors and zero horizontal overflow
            for tab in (
                "settings",
                "docker",
                "special-rules",
                "blocklists",
                "deploy",
                "keys",
                "system-settings",
                "audit-logs",
            ):
                page.evaluate(
                    f"""document.querySelector('.tab-btn[data-tab="{tab}"]').click();"""
                )
                page.wait_for(
                    f"document.getElementById('tab-{tab}').classList.contains('active')"
                )
                overflow = page.evaluate(
                    "document.documentElement.scrollWidth > window.innerWidth"
                )
                self.assertFalse(overflow, f"Desktop horizontal overflow on tab {tab}")

            # Open Create Key modal & verify Breeze Dark #383e45 surface and close cleanly
            page.evaluate("document.querySelector('.tab-btn[data-tab=\"keys\"]').click();")
            page.wait_for("!!document.getElementById('new-key-btn')")
            page.evaluate("document.getElementById('new-key-btn').click();")
            page.wait_for("!document.getElementById('create-key-modal').classList.contains('hidden')")
            modal_bg = page.evaluate(
                "getComputedStyle(document.querySelector('#create-key-modal .modal-card')).backgroundColor"
            )
            self.assertEqual(modal_bg, "rgb(56, 62, 69)")
            page.evaluate("document.getElementById('kf-cancel').click();")
            page.wait_for("document.getElementById('create-key-modal').classList.contains('hidden')")

            # Mobile viewport check (390x844) across settings & audit-logs
            page.set_viewport(390, 844)
            for tab in ("settings", "audit-logs"):
                page.evaluate(f"document.querySelector('.tab-btn[data-tab=\"{tab}\"]').click();")
                page.wait_for(f"document.getElementById('tab-{tab}').classList.contains('active')")
                mobile_overflow = page.evaluate(
                    "document.documentElement.scrollWidth > window.innerWidth"
                )
                self.assertFalse(mobile_overflow, f"Mobile horizontal overflow on tab {tab}")

            page.wait_for("!document.getElementById('audit-logs-table-body').textContent.includes('Loading data...')")
            page.drain_events(0.1)
            self.assertEqual(page.page_errors, [], f"Page errors: {page.page_errors}")
            self.assertEqual(page.console_errors, [], f"Console errors: {page.console_errors}")

    def _login_master(self, page: Any, daemon: Any) -> None:
        page.set_viewport(1440, 900)
        page.goto(daemon.base_url + "/")
        page.evaluate(
            f"""(() => {{
                document.getElementById('login-api-key').value = {json.dumps(daemon.master_api_key)};
                document.getElementById('login-signing-secret').value = {json.dumps(daemon.master_signing_secret)};
                document.getElementById('login-form').requestSubmit();
            }})()"""
        )
        page.wait_for("!document.getElementById('dashboard-container').classList.contains('hidden')")

    @req("REQ-006")
    def test_zone_one_click_toggle_preserves_sort_order_and_omits_unknown_fields(self) -> None:
        with _isolated_daemon() as daemon:
            master: CanonicalClient = daemon.client()
            zone_rule = master.json(
                "POST",
                "/api/firewall/zones",
                {
                    "zone": "local",
                    "rule_kind": "DockerTCP",
                    "value": "3006,ext,simply_dns_list,3005",
                    "enabled": True,
                    "comment": "bb ui toggle rule",
                    "sort_order": 50,
                },
                expected_status=201,
            )
            rule_id = zone_rule["id"]
            rule_id_js = json.dumps(rule_id)
            try:
                with HeadlessChromium() as page:
                    self._login_master(page, daemon)
                    page.evaluate("document.querySelector('.tab-btn[data-tab=\"settings\"]').click();")
                    page.wait_for("document.getElementById('tab-settings').classList.contains('active')")
                    page.wait_for(
                        f"""(() => {{
                            if (document.querySelector('[data-toggle-zone="' + CSS.escape({rule_id_js}) + '"]')) return true;
                            const rows = Array.from(document.querySelectorAll('#tab-settings tr'));
                            return rows.some(r => r.textContent.includes('bb ui toggle rule') && r.querySelector('[data-toggle-zone]'));
                        }})()""",
                        desc="zone rule row in #tab-settings",
                    )

                    # Spy on window.fetch for the outgoing PUT /firewall/zones/{id} payload and response.
                    page.evaluate(
                        """(() => {
                            window.__zonePutCapture = null;
                            const origFetch = window.fetch.bind(window);
                            window.fetch = async (input, init = {}) => {
                                const url = typeof input === 'string' ? input : (input && input.url) || '';
                                const method = (init.method || 'GET').toUpperCase();
                                const resp = await origFetch(input, init);
                                if (method === 'PUT' && url.includes('/firewall/zones/')) {
                                    window.__zonePutCapture = {
                                        url,
                                        method,
                                        status: resp.status,
                                        body: typeof init.body === 'string' ? init.body : '',
                                    };
                                }
                                return resp;
                            };
                        })()"""
                    )

                    clicked = page.evaluate(
                        f"""(() => {{
                            let btn = document.querySelector('[data-toggle-zone="' + CSS.escape({rule_id_js}) + '"]');
                            if (!btn) {{
                                const row = Array.from(document.querySelectorAll('#tab-settings tr'))
                                    .find(r => r.textContent.includes('bb ui toggle rule'));
                                btn = row ? row.querySelector('[data-toggle-zone]') : null;
                            }}
                            if (!btn) return false;
                            btn.click();
                            return true;
                        }})()"""
                    )
                    self.assertTrue(clicked, "Could not find [data-toggle-zone] button for rule")
                    page.wait_for("window.__zonePutCapture !== null", desc="PUT /firewall/zones/{id} capture")
                    capture = page.evaluate("window.__zonePutCapture")
                    self.assertEqual(
                        capture["status"],
                        200,
                        f"Zone toggle PUT failed with status {capture['status']}; body={capture['body']}",
                    )
                    sent = json.loads(capture["body"])
                    self.assertNotIn("container_name", sent)
                    self.assertFalse(sent["enabled"])
                    self.assertEqual(sent["sort_order"], 50)

                    zones = master.json("GET", "/api/firewall/zones", expected_status=200)
                    updated = next(z for z in zones if z["id"] == rule_id)
                    self.assertFalse(updated["enabled"])
                    self.assertEqual(updated["sort_order"], 50)

                    page.drain_events(0.1)
                    self.assertEqual(page.page_errors, [], f"Page errors: {page.page_errors}")
                    self.assertEqual(page.console_errors, [], f"Console errors: {page.console_errors}")
            finally:
                master.json("DELETE", f"/api/firewall/zones/{rule_id}", expected_status=(200, 204, 404))

    @req("REQ-014")
    def test_header_generate_and_apply_displays_hook_result_feedback(self) -> None:
        with _isolated_daemon() as daemon:
            master: CanonicalClient = daemon.client()
            mock_url = CTX["mock"].url()
            initial = master.json("GET", "/api/firewall/settings", expected_status=200)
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
            CTX["mock"].clear_requests()
            try:
                with HeadlessChromium() as page:
                    self._login_master(page, daemon)
                    page.wait_for(
                        "!document.getElementById('header-generate-apply-btn').classList.contains('hidden')"
                    )
                    page.evaluate(
                        """(() => {
                            window.__newNotifications = [];
                            const obs = new MutationObserver((muts) => {
                                for (const m of muts) {
                                    for (const node of m.addedNodes) {
                                        if (node.nodeType === 1) {
                                            const text = (node.innerText || node.textContent || '').trim();
                                            if (text) {
                                                window.__newNotifications.push({
                                                    text,
                                                    cls: node.className || '',
                                                });
                                            }
                                        }
                                    }
                                }
                            });
                            obs.observe(document.body, { childList: true, subtree: true });
                        })()"""
                    )
                    page.evaluate("document.getElementById('header-generate-apply-btn').click();")
                    page.wait_for("window.__newNotifications.length > 0", timeout=5.0, desc="toast notification")
                    hook_reqs = CTX["mock"].get_requests("/api/hooks/firewall-reload/execute")
                    self.assertGreaterEqual(len(hook_reqs), 1)
                    notifications = page.evaluate("window.__newNotifications")
                    self.assertTrue(
                        any(
                            "firewall-reload" in n["text"] and "200" in n["text"]
                            for n in notifications
                        ),
                        f"Expected notification referencing hook_name 'firewall-reload' and status_code '200', got: {notifications}",
                    )
                    page.drain_events(0.1)
                    self.assertEqual(page.page_errors, [], f"Page errors: {page.page_errors}")
                    self.assertEqual(page.console_errors, [], f"Console errors: {page.console_errors}")
            finally:
                master.json(
                    "PUT",
                    "/api/firewall/settings",
                    {
                        "docker_endpoint": initial.get("docker_endpoint") or mock_url,
                        "hook_executor_url": initial.get("hook_executor_url") or "",
                        "hook_reload_name": initial.get("hook_reload_name") or "firewall-reload",
                        "hook_update_containers_name": initial.get("hook_update_containers_name")
                        or "docker-update-containers",
                    },
                    expected_status=200,
                )

    @req("REQ-016")
    def test_audit_action_datalist_matches_canonical_backend_verbs(self) -> None:
        expected_verbs = {
            "CREATE_KEY",
            "UPDATE_KEY",
            "DELETE_KEY",
            "ROTATE_KEY",
            "ROTATE_SECRET",
            "UPDATE_SETTINGS",
            "CREATE_ZONE_RULE",
            "UPDATE_ZONE_RULE",
            "DELETE_ZONE_RULE",
            "CREATE_DOCKER_RULE",
            "UPDATE_DOCKER_RULE",
            "DELETE_DOCKER_RULE",
            "VALIDATE_SPECIAL_RULES",
            "REJECT_SPECIAL_RULES",
            "UPDATE_SPECIAL_RULES",
            "CREATE_BLOCKLIST",
            "UPDATE_BLOCKLIST",
            "DELETE_BLOCKLIST",
            "TEST_BLOCKLIST",
            "IMPORT_EXAMPLE",
            "GENERATE_FILES",
            "RELOAD_FIREWALL",
            "GENERATE_AND_RELOAD",
            "UPDATE_CONTAINERS_HOOK",
        }
        with _isolated_daemon() as daemon:
            master = daemon.client()
            seeded = master.json("POST", "/api/keys", {"name": "bb-ui-audit-seed"}, expected_status=201)
            master.json("DELETE", f"/api/keys/{seeded['id']}", expected_status=(200, 204))

            with HeadlessChromium() as page:
                self._login_master(page, daemon)
                page.evaluate("document.querySelector('.tab-btn[data-tab=\"audit-logs\"]').click();")
                page.wait_for("document.getElementById('tab-audit-logs').classList.contains('active')")
                options = page.evaluate(
                    "Array.from(document.querySelectorAll('#audit-action-options option')).map(o => o.value)"
                )
                self.assertEqual(set(options), expected_verbs)

                page.evaluate(
                    """(() => {
                        document.getElementById('audit-action-filter').value = 'CREATE_KEY';
                        document.getElementById('audit-search-btn').click();
                    })()"""
                )
                page.wait_for(
                    "!document.getElementById('audit-logs-table-body').textContent.includes('Loading data...')"
                )
                table_text = page.evaluate("document.getElementById('audit-logs-table-body').textContent")
                self.assertIn("CREATE_KEY", table_text)
                page.drain_events(0.1)
                self.assertEqual(page.page_errors, [], f"Page errors: {page.page_errors}")
                self.assertEqual(page.console_errors, [], f"Console errors: {page.console_errors}")

    @req("REQ-018")
    def test_audit_filter_aria_labels_and_mobile_grid_zero_overflow(self) -> None:
        all_tabs = (
            "settings",
            "docker",
            "special-rules",
            "blocklists",
            "deploy",
            "keys",
            "system-settings",
            "audit-logs",
        )
        with _isolated_daemon() as daemon, HeadlessChromium() as page:
            self._login_master(page, daemon)

            aria_labels = page.evaluate(
                """(() => ['audit-action-filter', 'audit-ip-filter', 'audit-key-filter'].map(id => {
                    const el = document.getElementById(id);
                    return { id, ariaLabel: el ? (el.getAttribute('aria-label') || '').trim() : null };
                }))()"""
            )
            for item in aria_labels:
                self.assertTrue(
                    bool(item["ariaLabel"]),
                    f"Missing non-empty aria-label on #{item['id']}: {item}",
                )

            page.set_viewport(390, 844)
            checked_elements = 0
            for tab in all_tabs:
                page.evaluate(f"document.querySelector('.tab-btn[data-tab=\"{tab}\"]').click();")
                page.wait_for(f"document.getElementById('tab-{tab}').classList.contains('active')")
                metrics = page.evaluate(
                    f"""(() => {{
                        const tabEl = document.getElementById('tab-{tab}');
                        const grids = Array.from(tabEl.querySelectorAll('.grid-2')).filter(g => g.offsetParent !== null);
                        const gridInfo = grids.map(g => {{
                            const cols = getComputedStyle(g).gridTemplateColumns.trim().split(/\\s+/).filter(Boolean);
                            const childOverflow = Array.from(g.children).some(ch => ch.getBoundingClientRect().right > window.innerWidth + 1);
                            return {{ colCount: cols.length, childOverflow }};
                        }});
                        const visibleContainers = Array.from(
                            tabEl.querySelectorAll('form, #system-settings-grid, #audit-action-filter, #audit-ip-filter, #audit-key-filter')
                        ).filter(el => el.offsetParent !== null);
                        const containerOverflow = visibleContainers
                            .filter(el => el.getBoundingClientRect().right > window.innerWidth + 1)
                            .map(el => el.id || el.tagName);
                        return {{
                            scrollWidth: document.documentElement.scrollWidth,
                            innerWidth: window.innerWidth,
                            gridInfo,
                            checkedCount: visibleContainers.length,
                            containerOverflow,
                        }};
                    }})()"""
                )
                self.assertLessEqual(
                    metrics["scrollWidth"],
                    metrics["innerWidth"],
                    f"Mobile horizontal overflow on tab {tab}: {metrics}",
                )
                self.assertEqual(
                    metrics["containerOverflow"],
                    [],
                    f"Visible form/grid controls overflowed mobile viewport on tab {tab}: {metrics}",
                )
                checked_elements += metrics["checkedCount"]
                for g in metrics["gridInfo"]:
                    self.assertEqual(
                        g["colCount"],
                        1,
                        f"Expected single-column .grid-2 on mobile tab {tab}, got {g}",
                    )
                    self.assertFalse(
                        g["childOverflow"],
                        f".grid-2 child overflowed mobile viewport on tab {tab}: {g}",
                    )

            self.assertGreater(checked_elements, 0, "Expected visible forms/grids/filters on mobile tabs")
            page.wait_for("!document.getElementById('audit-logs-table-body').textContent.includes('Loading data...')")
            page.drain_events(0.1)
            self.assertEqual(page.page_errors, [], f"Page errors: {page.page_errors}")
            self.assertEqual(page.console_errors, [], f"Console errors: {page.console_errors}")

    @req("REQ-018")
    def test_unified_zone_rule_modal_modes_and_comfortable_width(self) -> None:
        with _isolated_daemon() as daemon, HeadlessChromium() as page:
            self._login_master(page, daemon)
            page.evaluate("document.querySelector('.tab-btn[data-tab=\"settings\"]').click();")
            page.wait_for("document.getElementById('tab-settings').classList.contains('active')")
            page.wait_for("Boolean(document.getElementById('btn-new-zone-rule'))")
            page.evaluate("document.getElementById('btn-new-zone-rule').click();")
            page.wait_for("!document.getElementById('zone-rule-modal').classList.contains('hidden')")

            card_width = page.evaluate(
                "document.querySelector('#zone-rule-modal .modal-card-form').getBoundingClientRect().width"
            )
            self.assertGreaterEqual(card_width, 700, f"Zone rule modal too narrow on desktop: {card_width}px")

            # Host mode -> OpenPortsTCP and RedirectPortTCP
            page.evaluate(
                """(() => {
                    document.getElementById('zr-zone').value = 'open';
                    document.getElementById('zr-zone').dispatchEvent(new Event('change'));
                    document.querySelector('[data-zr-mode="host"]').click();
                    const p = document.getElementById('zr-host-port');
                    p.value = '8080';
                    p.dispatchEvent(new Event('input'));
                })()"""
            )
            self.assertEqual(page.evaluate("document.getElementById('zr-kind').value"), "OpenPortsTCP")
            self.assertEqual(page.evaluate("document.getElementById('zr-value').value"), "8080")

            page.evaluate(
                """(() => {
                    const r = document.getElementById('zr-host-redirect-port');
                    r.value = '8443';
                    r.dispatchEvent(new Event('input'));
                })()"""
            )
            self.assertEqual(page.evaluate("document.getElementById('zr-kind').value"), "RedirectPortTCP")
            self.assertEqual(page.evaluate("document.getElementById('zr-value').value"), "8080,8443")

            # DNAT host mode -> DnatPortUDP
            page.evaluate(
                """(() => {
                    document.getElementById('zr-proto').value = 'UDP';
                    document.getElementById('zr-proto').dispatchEvent(new Event('change'));
                    document.querySelector('[data-zr-mode="dnat"]').click();
                    for (const [id, val] of [
                        ['zr-dnat-port-in', '47999'],
                        ['zr-dnat-iface', 'lan0'],
                        ['zr-dnat-ipv4', '192.0.2.20'],
                        ['zr-dnat-ipv6', '2001:db8::20'],
                        ['zr-dnat-port-target', '47999'],
                    ]) {
                        const el = document.getElementById(id);
                        el.value = val;
                        el.dispatchEvent(new Event('input'));
                    }
                })()"""
            )
            self.assertEqual(page.evaluate("document.getElementById('zr-kind').value"), "DnatPortUDP")
            self.assertEqual(
                page.evaluate("document.getElementById('zr-value').value"),
                "47999,lan0,192.0.2.20,2001:db8::20,47999",
            )

            # Docker mode -> DockerTCP (no container IP)
            page.evaluate(
                """(() => {
                    document.getElementById('zr-proto').value = 'TCP';
                    document.getElementById('zr-proto').dispatchEvent(new Event('change'));
                    document.querySelector('[data-zr-mode="docker"]').click();
                    for (const [id, val] of [
                        ['zr-helper-extport', '443'],
                        ['zr-helper-net', 'ext'],
                        ['zr-helper-container', 'traefik'],
                        ['zr-helper-cport', '443'],
                    ]) {
                        const el = document.getElementById(id);
                        el.value = val;
                        el.dispatchEvent(new Event('input'));
                    }
                })()"""
            )
            self.assertEqual(page.evaluate("document.getElementById('zr-kind').value"), "DockerTCP")
            self.assertEqual(page.evaluate("document.getElementById('zr-value').value"), "443,ext,traefik,443")

            # ip_autor disables host mode button
            page.evaluate(
                """(() => {
                    const z = document.getElementById('zr-zone');
                    z.value = 'ip_autor';
                    z.dispatchEvent(new Event('change'));
                })()"""
            )
            self.assertTrue(page.evaluate("document.querySelector('[data-zr-mode=\"host\"]').disabled"))
            self.assertFalse(page.evaluate("document.querySelector('[data-zr-mode=\"dnat\"]').disabled"))
            self.assertFalse(page.evaluate("document.querySelector('[data-zr-mode=\"docker\"]').disabled"))

            # Close via Escape
            page.evaluate("document.getElementById('zone-rule-modal').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));")
            page.wait_for("document.getElementById('zone-rule-modal').classList.contains('hidden')")
            page.drain_events(0.1)
            self.assertEqual(page.page_errors, [], f"Page errors: {page.page_errors}")
            self.assertEqual(page.console_errors, [], f"Console errors: {page.console_errors}")
