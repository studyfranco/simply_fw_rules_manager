# `simply_fw_rules_manager` — Documentation Index (`docs/INDEX.md`)

Single entry point to durable repository documentation (policy: **strictly 2 root Markdown files** [`README.md`](../README.md) and [`AGENT.MD`](../AGENT.MD), **zero working `.md` files in Git**).

---

## Role-Based Navigation

| Role | Priority Reading | Scope |
| :--- | :--- | :--- |
| **`scout-researcher`** | [`AGENT.MD`](../AGENT.MD) -> [`specs/GOALS.md`](specs/GOALS.md) | Cross-repo/Ansible/UI discovery (writes off-repo `RESEARCH_BRIEF.md` in session scratch only) |
| **`planner` & `spec-auditor`** | [`specs/GOALS.md`](specs/GOALS.md), [`specs/FEATURES.md`](specs/FEATURES.md) | `isolate` boundaries, ecosystem topology, `REQ-001`..`REQ-018` + Gherkin specs |
| **`feature-design-back` & `dev-back`** | [`contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md), [`contracts/RBAC_MODEL.md`](contracts/RBAC_MODEL.md), [`specs/FEATURES.md`](specs/FEATURES.md) | Axum `/api/*` routes, `CANONICAL_V1`, 3-stage validator, generator, hook client |
| **`feature-design-front` & `dev-front`** | [`contracts/UI_CONTRACT.md`](contracts/UI_CONTRACT.md), [`contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md) | KDE Breeze Dark SPA (`static/`), DOM selectors, `.identity-pill`, subpath safety |
| **`dev-db`** | [`contracts/SCHEMA.MD`](contracts/SCHEMA.MD), [`architecture/FILE_MAP.MD`](architecture/FILE_MAP.MD) | SeaORM 2.0 SQL-agnostic migrations (`sqlite`/`postgres`/`mysql`), indexes, cipher fields |
| **`contract-verifier`, `qa-test-author` & `feature-verifier`** *(black-box)* | [`specs/FEATURES.md`](specs/FEATURES.md), [`contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md), [`contracts/RBAC_MODEL.md`](contracts/RBAC_MODEL.md), [`contracts/SCHEMA.MD`](contracts/SCHEMA.MD), [`contracts/UI_CONTRACT.md`](contracts/UI_CONTRACT.md) | STDD `@req` acceptance suite (`tests_blackbox/`), `verify_req_traceability.sh`, Stage 6a |
| **Operator / Ansible Integrator** | [`../ansible/README.md`](../ansible/README.md), [`../.agents/skills/use-fw-rules-manager/SKILL.md`](../.agents/skills/use-fw-rules-manager/SKILL.md), [`../README.md`](../README.md) | Full `simply_*` ecosystem Ansible automation (`isolate` / `ext`, host firewall & containers) |

---

## Durable Document Inventory

- [`specs/GOALS.md`](specs/GOALS.md) — Mission, non-goals, `isolate` vs `ext` boundaries, synthetic documentation policy.
- [`specs/FEATURES.md`](specs/FEATURES.md) — Executable functional specification (`REQ-001`..`REQ-018`) with Gherkin scenarios verified by `tests_blackbox/`.
- [`contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md) — Complete HTTP endpoint catalog, payloads, query filters, and status codes.
- [`contracts/RBAC_MODEL.md`](contracts/RBAC_MODEL.md) — `CANONICAL_V1` HMAC-SHA256 signing, Master pinning, Parent/Daughter delegation, and IP bindings.
- [`contracts/SCHEMA.MD`](contracts/SCHEMA.MD) — SeaORM 2.0 relational tables, constraints, and composite indexes.
- [`contracts/UI_CONTRACT.md`](contracts/UI_CONTRACT.md) — Breeze Dark DOM contract, `.identity-pill`, modals, filters, and desktop/mobile viewport invariants.
- [`architecture/FILE_MAP.MD`](architecture/FILE_MAP.MD) — Repository directory and module map.
- [`assets/architecture.svg`](assets/architecture.svg) — Self-contained Breeze Dark SVG architecture diagram embedded in [`../README.md`](../README.md).
- [`../ansible/README.md`](../ansible/README.md) — Ecosystem Debian/Docker/Systemd Ansible deployment reference.
- [`../.agents/skills/use-fw-rules-manager/SKILL.md`](../.agents/skills/use-fw-rules-manager/SKILL.md) — In-repo operator skill and API cookbook.
