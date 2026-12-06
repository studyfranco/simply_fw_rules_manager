"""Strictly black-box browser UI acceptance tests using headless Chromium CDP."""

from __future__ import annotations

import json
import unittest
from typing import Any, Callable

from cdp_helper import HeadlessChromium
from run_blackbox import CTX, CanonicalClient


def req(*req_ids: str) -> Callable[[Any], Any]:
    def _dec(fn: Any) -> Any:
        existing = tuple(getattr(fn, "TAGS", ()))
        fn.TAGS = tuple(dict.fromkeys(existing + req_ids))
        return fn

    return _dec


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
        daemon = CTX["daemon"]
        with HeadlessChromium() as page:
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
