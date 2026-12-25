# `simply_fw_rules_manager` — WebUI Contract (`UI_CONTRACT.md`)

Maps `REQ-017` and `REQ-018` to exact DOM `#id` / `[data-*]` selectors, Breeze Dark visual invariants, user journeys, and expected HTTP calls. Use this contract for browser/QA automation without inspecting `static/`.

---

## 1. Visual Theme & Breeze Dark Layout Invariants (`REQ-017`, `REQ-018`)

- **Palette Tokens**: Background `#232629`, card surface `#31363b`, elevated card/modal surface `#383e45`, elevated modal border `#565b63`, input background `#17191b`, primary accent `#1cdc9a`, secondary highlight `#3daee9`, default border `#4d5057`, danger `#e74c3c`.
- **Container Width**: `.container` spans `max-width: min(2400px, 96vw)` with fluid side padding so wide firewall/audit tables render cleanly without viewport clipping.
- **Sticky Header & Single Identity Pill**:
  - `#top-bar` wraps `.header` + `.tab-nav` as a single sticky bar (`z-index: 30`) gaining `.stuck` on scroll.
  - `#current-key-tier` uses the unified `.identity-pill` pill style (`.identity-pill-master` / `.identity-pill-parent` / `.identity-pill-daughter` + `.identity-pill-dot` + key tier/name display).
- **Transitions & Surfaces**:
  - `@keyframes fadeIn` and `.container` / `.container.hidden` transitions are **opacity-only** (zero `transform` animations on containers or modals).
  - `.login-card` and `.modal-card` use elevated `#383e45` surfaces with `#565b63` borders; Cancel buttons use `.btn-cancel`; permission/toggle checkboxes inside forms/modals use `.checkbox-container`.
  - Secret reveal outputs (`#secret-reveal-key-val`, `#secret-reveal-secret-val`) render on a single line with `text-overflow: ellipsis` and dedicated Copy triggers.

---

## 2. Login Screen & Navigation (`REQ-017`)

- **Login Screen (`#login-screen`, `#login-form`)**:
  - Inputs: `#login-api-key` (`X-API-Key`), `#login-signing-secret` (`Signing Secret`), `#login-api-base` (`API Base Path Override`, e.g. `/api` or `/fw/api`).
  - Error banner: `#login-error` (`.hidden` removed on auth failure).
  - HTTP: `GET <api_base>/auth/me` signed with `CANONICAL_V1`.
- **Dashboard Shell (`#dashboard-container`)**:
  - Header controls: `#header-actions`, `#header-generate-apply-btn` (visible when `is_master || can_deploy_and_reload`), `#current-key-tier` (`.identity-pill`), `#refresh-btn`, `#logout-btn`.
  - Tabs (`[data-tab]`):
    - `settings` (`#tab-settings`)
    - `docker` (`#tab-docker`)
    - `special-rules` (`#tab-special-rules`)
    - `blocklists` (`#tab-blocklists`)
    - `deploy` (`#tab-deploy`)
    - `keys` (`#keys-tab-btn`, `#tab-keys`; visible when `is_master || can_manage_keys`)
    - `system-settings` (`#system-settings-tab-btn`, `#tab-system-settings`; Master-only)
    - `audit-logs` (`#audit-tab-btn`, `#tab-audit-logs`; Master-only)

---

## 3. Domain Tabs & Modal Selectors (`REQ-018`)

- **Interfaces & Zones (`#tab-settings`)**:
  - Network/GeoIP form: `#settings-network-form`, `#cfg-main-inter`, `#cfg-inter-out`, `#cfg-inter-outside`, `#cfg-inter-intern-local`, `#cfg-inter-local`, `#cfg-inter-dhcp`, `#cfg-inter-norules`, `#cfg-ip-autor`, `#cfg-ip-autor-dnat-tcp`, `#cfg-ip-autor-dnat-udp`, `#cfg-country-open`, `#cfg-blocked-country`, `#cfg-blocked-country-2`.
  - Zone rules: `#zone-filter-select`, `#zone-search-input`, `#btn-new-zone-rule`, row actions `[data-toggle-zone]`, `[data-edit-zone]`, `[data-delete-zone]`.
  - Zone modal (`#zone-rule-modal`, `#zone-rule-editor-form`, `width: min(94vw, 880px)` on desktop):
    - Unified need selector: `[data-zr-mode="host" | "dnat" | "docker"]` (switches visible panels `#zr-host-panel`, `#zr-dnat-panel`, `#zr-docker-panel` and synchronizes `#zr-kind` + `#zr-value` live).
    - Host mode fields: `#zr-proto`, `#zr-host-port`, `#zr-host-redirect-port` (empty = `OpenPorts*`, set & different = `RedirectPort*`). Disabled when `#zr-zone` is `ip_autor`.
    - DNAT host mode fields: `#zr-proto`, `#zr-dnat-port-in`, `#zr-dnat-iface`, `#zr-dnat-ipv4`, `#zr-dnat-ipv6`, `#zr-dnat-port-target` (`DnatPort*`).
    - Docker mode fields: `#zr-proto`, `#zr-helper-extport`, `#zr-helper-net`, `#zr-helper-container`, `#zr-helper-cport` (`Docker*`, stores `port_ext,network,container_name,port_target` — no container IP; Docker discovery via `tcp://dockersocprox:2375` provides autocomplete and generation-time presence validation).
    - Core synced fields: `#zr-zone`, `#zr-kind`, `#zr-value`, `#zr-order`, `#zr-comment`, `#zr-enabled`, `#zr-cancel`.
  - HTTP: `GET`/`PUT /firewall/settings`, `GET`/`POST /firewall/zones`, `PUT`/`DELETE /firewall/zones/{id}`.
- **Docker & Containers (`#tab-docker`)**:
  - Networks form: `#docker-networks-settings-form`, `#dk-net-internet`, `#dk-net-access`.
  - Inter-container rules: `#docker-rule-search`, `#btn-new-docker-rule`, row actions `[data-toggle-dkrule]`, `[data-edit-dkrule]`, `[data-delete-dkrule]`.
  - Live discovery lists: `#dl-containers` / `#dl-docker-containers`, `#dl-networks` / `#dl-docker-networks`.
  - Modal (`#docker-rule-modal`, `#docker-rule-editor-form`): `#dkr-src`, `#dkr-dst`, `#dkr-net`, `#dkr-proto`, `#dkr-ports`, `#dkr-order`, `#dkr-comment`, `#dkr-enabled`, `#dkr-cancel`.
  - HTTP: `GET`/`POST /firewall/docker-rules`, `PUT`/`DELETE /firewall/docker-rules/{id}`, `GET /docker/discovery`.
- **Special Rules (`#tab-special-rules`)**:
  - Editor & Validator: `#special-rules-textarea`, `#special-allow-warnings`, `#btn-validate-special`, `#btn-save-special`, `#special-validation-slot`, `[data-insert-fn]`.
  - HTTP: `GET`/`PUT /firewall/special-rules`, `POST /firewall/special-rules/validate`.
- **Blocklists (`#tab-blocklists`)**:
  - List controls: `#blocklist-search`, `#btn-new-blocklist`, row actions `[data-toggle-bl]`, `[data-test-bl]`, `[data-edit-bl]`, `[data-delete-bl]`.
  - Modal (`#blocklist-modal`, `#blocklist-editor-form`): `#bl-name`, `#bl-url`, `#bl-desc`, `#bl-order`, `#bl-enabled`, `#bl-cancel`.
  - HTTP: `GET`/`POST /firewall/blocklists`, `PUT`/`DELETE /firewall/blocklists/{id}`, `POST /firewall/blocklists/{id}/test`.
- **Deploy & Hook (`#tab-deploy`)**:
  - Config form (`#deploy-config-form`): `#dp-docker-endpoint`, `#dp-output-dir`, `#dp-tools-path`, `#dp-hook-url`, `#dp-hook-key`, `#dp-hook-secret`, `#dp-hook-reload`, `#dp-hook-update`.
  - Actions: `#btn-generate-files`, `#btn-reload-fw`, `#btn-generate-and-reload`, `#btn-deploy-import`, `#btn-deploy-update-containers`.
  - HTTP: `GET /firewall/preview`, `POST /firewall/import`, `POST /firewall/generate`, `POST /firewall/reload`, `POST /firewall/generate-and-reload`, `POST /firewall/update-containers`.
- **API Keys (`#tab-keys`)**:
  - Controls: `#new-key-btn`, row actions `[data-edit-key]`, `[data-rotate-key]`, `[data-rotate-secret]`, `[data-delete-key]`.
  - Create/Edit modal (`#create-key-modal`, `#key-editor-form`, `.btn-modal-close`, `#create-key-close-x`): `#kf-name`, `#kf-bound-ips`, `#kf-manage-keys`, `#kf-manage-settings`, `#kf-manage-special`, `#kf-manage-blocklists`, `#kf-deploy`, `#kf-submit-btn`, `#kf-cancel`.
  - Secret reveal modal (`#secret-reveal-modal`): `#secret-reveal-key-val`, `#secret-reveal-secret-val`, `#btn-copy-secret-key`, `#btn-copy-secret-val`, `#secret-reveal-done`.
- **System Settings & Audit Logs (`#tab-system-settings`, `#tab-audit-logs`)**:
  - System config grid: `#system-settings-grid` (`GET /system/settings`).
  - Audit filters: `#audit-action-filter` (`#audit-action-options`), `#audit-ip-filter`, `#audit-key-filter`, `#audit-since-filter`, `#audit-until-filter`, `#audit-search-btn`, `#audit-clear-btn`.
  - Audit table & pagination: `#audit-logs-table-body` (6 columns: Timestamp, API Key, Client IP, Action, Target, Details), `#audit-btn-prev`, `#audit-page-indicator`, `#audit-btn-next`.

---

## 4. Subpath, Viewport & Error Invariants (`REQ-017`, `REQ-018`)

- Prefix-preserving (`#login-api-base` = `/preserved/api`) and path-stripping (`#login-api-base` = `/api`) reverse proxies must both authenticate cleanly and load relative assets (`style.css`, `app.js`, `favicon.svg`).
- Desktop (`1440x900`) and mobile (`390x844`) viewports must render with `document.documentElement.scrollWidth <= window.innerWidth`, zero uncaught page errors, zero console errors, and zero HTTP `>= 500` responses during operator flows.
