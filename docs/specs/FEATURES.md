# `simply_fw_rules_manager` — Executable Feature Specification (`FEATURES.md`)

Authoritative STDD v1.3.0 specification for `simply_fw_rules_manager`. Every active `REQ-XXX` below maps bidirectionally (100% coverage, zero orphans) to black-box acceptance tests in `tests_blackbox/` enforced by `scripts/verify_req_traceability.sh`.

---

## 1. Service Health & Authentication Foundation

### REQ-001 Unauthenticated Liveness and Readiness Probes
The HTTP service shall expose unauthenticated `/health`, `/healthz`, `/ready`, and `/readyz` probes verifying process liveness and live database + Master-key readiness.
```gherkin
Given the simply_fw_rules_manager service is running with an initialized database and pinned Master key
When an unauthenticated client sends GET /health, GET /healthz, GET /ready, or GET /readyz
Then /health and /healthz return HTTP 200 with {"status":"ok"}
And /ready and /readyz return HTTP 200 with {"status":"ready"}
```

### REQ-002 CANONICAL_V1 HMAC-SHA256 Authentication, ReplayGuard, OriginalUri & Strict JSON
All `/api/*` endpoints shall require valid `X-API-Key`, `X-Timestamp` (UTC Unix seconds within +/-300s), and `X-Signature-256: sha256=<hex>` over `<METHOD>\n<ORIGINAL_URI_PATH_AND_QUERY>\n<TIMESTAMP>\n<RAW_BODY_UTF8>`, enforce single-use replay protection, enforce `bound_ips` with trusted-proxy resolution, and reject unknown JSON fields.
```gherkin
Given a client calls an /api/* endpoint
When authentication headers are missing, expired (>300s skew), replayed with identical (key, timestamp, signature), or invalid
Then the service rejects the request with HTTP 401 before invoking any handler
When a request payload includes an undocumented JSON field
Then the strict extractor rejects it with HTTP 400 or 422 JSON error
And when the signed path preserves a reverse-proxy prefix before Axum routing
Then OriginalUri verification preserves and authenticates the original path and query
```

### REQ-003 Single MasterPin & 403-Before-404 RBAC Delegation
The database and runtime shall pin a single Master API key via `MasterPin`, enforce `is_master` privilege exclusively for Audit Logs & System Settings, enforce subset delegation rules for Parent (`can_manage_keys`) and Daughter keys, and check authorization permissions (`403`) before revealing resource existence (`404`).
```gherkin
Given a caller holds a non-Master API key lacking a domain scope (settings, special_rules, blocklists, deploy, or keys)
When the caller accesses GET/PUT/DELETE on a domain endpoint or non-existent UUID
Then the server returns HTTP 403 Forbidden rather than 404 Not Found
And non-Master callers accessing GET /api/audit or GET /api/system/settings receive 403 Forbidden
And non-Master keys cannot grant or elevate management scopes beyond Master rules
```

### REQ-004 API Key Lifecycle, Secret Rotation & CIDR Binding
Authorized callers (`is_master` or `can_manage_keys`) shall inspect their profile via `GET /api/auth/me` and create, list, update (`PUT`/`PATCH`), rotate key ID, rotate signing secret, bind client IP/CIDRs (`bound_ips`), and revoke accessible sub-keys while preventing deletion of the Master key.
```gherkin
Given a caller with Master or Parent key management permission
When they mint a Daughter key via POST /api/keys with bound_ips set to "198.51.100.0/24"
Then raw_key and signing_secret are returned once in plaintext and stored hashed/encrypted
And POST /api/keys/{id}/rotate and POST /api/keys/{id}/rotate-secret invalidate prior credentials
And DELETE /api/keys/{master_id} is rejected with HTTP 403 Forbidden
```

---

## 2. Firewall Policy, Zone Rules & Docker Topology

### REQ-005 Global Firewall Settings, Trusted IPs, GeoIP & Hook Profile Sealing
Authorized callers (`can_manage_settings`) shall retrieve and update global `firewall.settings` arrays (interfaces, Docker networks, `IPAutor`, `IPAutorDnatPortTCP`/`UDP`), GeoIP filters, Docker endpoint, `output_dir`, `tools_script_path`, and `simply_hook_executor` credentials encrypted at rest.
```gherkin
Given an authenticated caller with can_manage_settings
When they PUT /api/firewall/settings updating main_inter, ip_autor ("192.0.2.10"), country_open_port, or hook_executor settings
Then GET /api/firewall/settings reflects the updated configuration
And plaintext hook_executor_signing_secret is never echoed in GET responses (only has_hook_signing_secret=true)
And invalid IP/CIDR or unsafe path inputs fail closed with HTTP 400 or 422
```

### REQ-006 Zone Port & NAT Rules CRUD and Ordering
Authorized callers (`can_manage_settings`) shall list, create, update, toggle `enabled`, and delete zone rules across `ip_autor`, `internal`, `local`, `open`, and `ww` for TCP/UDP open ports (`OpenPortsTCP/UDP`), local redirects (`RedirectPortTCP/UDP`), host DNAT (`DnatPortTCP/UDP`), and Docker forwards (`DockerTCP/UDP`). Zone `ip_autor` supports `DnatPortTCP/UDP` (merged deduplicated with `fw_settings.ip_autor_dnat_port_tcp/udp` in `firewall.settings`) and `DockerTCP/UDP`, while rejecting `OpenPorts*`/`RedirectPort*` to match `scripts_etc/firewall`.
```gherkin
Given a caller with can_manage_settings
When they create a zone rule via POST /api/firewall/zones (e.g. local DockerTCP "3006,ext,simply_dns_list,3005" or ip_autor DnatPortTCP "443,lan0,192.0.2.20,,443")
Then GET /api/firewall/zones returns the rule with its parsed fields and live container status
And PUT /api/firewall/zones/{id} updates enabled/order/value cleanly
And DELETE /api/firewall/zones/{id} removes the rule from the database
And POST /api/firewall/zones with zone "ip_autor" and rule_kind "OpenPortsTCP" is rejected with HTTP 400 or 422
```

### REQ-007 Docker Inter-Container Flow Rules (`dockerAccessBetweenThem`)
Authorized callers (`can_manage_settings`) shall list, create, update, toggle `enabled`, and delete inter-container flow rules specifying `source_container`, `destination_container`, `network_name`, `proto` (`tcp`/`udp`), and `;`-delimited `ports`.
```gherkin
Given a caller with can_manage_settings
When they create an inter-container rule via POST /api/firewall/docker-rules between valid container names
Then the tuple is stored in deterministic order and enriched with live source/destination status on GET /api/firewall/docker-rules
And PUT or DELETE /api/firewall/docker-rules/{id} mutates or deletes the rule with audit attribution
```

### REQ-008 Live Docker Topology Discovery & Graceful Fallback
Authorized callers (`can_manage_settings`, `can_manage_special_rules`, or `can_deploy_and_reload`) shall query `GET /api/docker/discovery` to retrieve discovered containers (`running`, `stopped`, attached networks) and networks from the configured Unix socket or HTTP TCP Docker proxy (`tcp://dockersocprox:2375` on `isolate` `internal: true`), degrading gracefully without 500 errors if the Docker daemon is unreachable. Docker NAT rules (`DockerTCP`/`DockerUDP`) never store or emit container IP addresses—only `port_ext,network,container_name,port_target`—and discovery is used strictly to validate container presence during rule generation and provide optional UI name completion.
```gherkin
Given a Docker endpoint is configured in fw_settings
When an authorized caller sends GET /api/docker/discovery against a live or unavailable Docker daemon
Then HTTP 200 OK is returned with structured containers and networks arrays plus diagnostic error string if unreachable
```

---

## 3. Custom Rules Validator & Blocklist Feeds

### REQ-009 Special Rules Script Editor, `firewall.tools` Reference & 3-Stage Validator
Authorized callers (`can_manage_special_rules`) shall inspect helper functions parsed from `firewall.tools`, dry-run validation via `POST /api/firewall/special-rules/validate`, and persist `firewall.rules.special` via `PUT /api/firewall/special-rules` strictly after passing `bash -n`, `shellcheck`, and `$CHAIN*`/`$IPS*` variable checks.
```gherkin
Given a caller with can_manage_special_rules
When they validate or save a script with a Bash syntax error or an undefined $UNKNOWN_FW_VAR reference
Then POST /validate reports valid=false with diagnostics
And PUT /api/firewall/special-rules rejects invalid scripts with HTTP 422 Unprocessable Entity
When the script uses declared variables and valid Bash syntax
Then PUT /api/firewall/special-rules persists the script and GET /api/firewall/tools-functions lists parsed @fn helpers
```

### REQ-010 Blocklists CRUD & SSRF-Safe Live HTTP Feed Tester
Authorized callers (`can_manage_blocklists`) shall create, update, enable/disable, and delete external feed entries (`firewall.get.list`), preview rendered `generate_list` entries, and invoke `POST /api/firewall/blocklists/{id}/test` with SSRF protection against private/link-local/loopback targets unless explicitly bounded in test-safe configuration.
```gherkin
Given a caller with can_manage_blocklists
When they create a blocklist entry with an RFC 2606 feed URL (e.g. "https://exporter.example.test/feed/v1/tok/list.txt")
Then GET /api/firewall/blocklists includes the entry and script_preview renders generate_list
When they test a private loopback/metadata URL if SSRF rejection applies or unreachable feed
Then SSRF checks fail closed on restricted destinations and valid feeds report entry counts cleanly
```

---

## 4. Artifact Preview, Generation, Import & Hook Execution

### REQ-011 Live Bundle Preview & Active Container Rule Filtering
Authorized callers (`can_manage_settings` or `can_deploy_and_reload`) shall retrieve `GET /api/firewall/preview` rendering `firewall.settings`, `firewall.rules.special`, and `firewall.get.list` while validating `DockerTCP`/`DockerUDP`/`dockerAccessBetweenThem` rules against active `running` containers discovered via Docker when reachable (omitting absent/stopped containers) without writing container IP addresses into the generated configuration.
```gherkin
Given enabled Docker rules exist for both a running container and a stopped/missing container against a mock Docker daemon
When the caller requests GET /api/firewall/preview
Then the rendered firewall.settings includes only the running container rule (as ext_port,network,container_name,target_port without container IP) and counts skipped inactive rules accurately
```

### REQ-012 In-Place Firewall Bundle Generation on Disk
Authorized callers (`can_deploy_and_reload`) shall invoke `POST /api/firewall/generate` to write `firewall.settings` (`0700`), `firewall.rules.special` (`0700`), and `firewall.get.list` (`0700`) directly into the configured `FW_OUTPUT_DIR` without breaking bind-mounted files.
```gherkin
Given a configured writable FW_OUTPUT_DIR
When a caller with can_deploy_and_reload invokes POST /api/firewall/generate
Then HTTP 200 OK returns the 3 written file paths and bundle preview
And all 3 files exist on disk matching the rendered firewall scripts
```

### REQ-013 Bootstrap Import from Reference Firewall Scripts
Authorized callers (`can_deploy_and_reload`) shall invoke `POST /api/firewall/import` with confined directory validation to parse baseline `firewall.settings`, `firewall.rules.special`, and `firewall.get.list` scripts (defaulting to confined `FW_IMPORT_DIR` or `example/MainServ/etc_firewall`), rejecting path traversal outside confined roots.
```gherkin
Given an authorized caller with can_deploy_and_reload
When they invoke POST /api/firewall/import with a traversal path like "../../etc"
Then the service rejects the request with HTTP 400 or 403
And when invoked on valid confined scripts, settings, zone rules, special rules, and blocklists are imported cleanly
```

### REQ-014 Signed `simply_hook_executor` Reload & Container Update Triggers
Authorized callers (`can_deploy_and_reload`) shall trigger `POST /api/firewall/reload`, `POST /api/firewall/generate-and-reload`, and `POST /api/firewall/update-containers`, sending `CANONICAL_V1`-signed requests (`X-API-Key`, `X-Timestamp`, `X-Signature-256`) to the configured `simply_hook_executor` endpoint and returning execution output/status.
```gherkin
Given hook_executor_url, hook_executor_api_key, and hook_executor_signing_secret are configured
When the caller triggers POST /api/firewall/generate-and-reload
Then all 3 firewall files are written to disk before dispatching a signed POST to simply_hook_executor
And the response reports the verified hook execution status and stdout/exit code
```

---

## 5. System Introspection, Audit Logs & WebUI Operations

### REQ-015 Master-Only System Settings & Daemon Counter Introspection
Master keys shall inspect effective daemon configuration, encryption status, database backend, and live rule/key counts via `GET /api/system/settings` (and alias `GET /api/settings`), while non-Master keys receive `403 Forbidden`.
```gherkin
Given a Master API key and a scoped non-Master API key
When both request GET /api/system/settings
Then the Master key receives HTTP 200 with redaction-safe config and entity counts
And the non-Master key receives HTTP 403 Forbidden
```

### REQ-016 Immutable Audit Logs Query & Inclusive `until` Filtering
Every mutating action (keys, settings, zones, docker rules, special rules, blocklists, generate, import, reload) shall write a `NOT NULL`-attributed audit log row queryable exclusively by Master keys via `GET /api/audit` / `GET /api/audit-logs` with filters (`action`, `client_ip`, `api_key`, `since`, `until` inclusive `timestamp <= until`, `limit`, `offset`).
```gherkin
Given multiple mutating actions have occurred under distinct API keys
When the Master key queries GET /api/audit with action, api_key, and exact timestamp in until
Then matching audit events are returned in descending timestamp order including rows where timestamp == until
And when the creating Daughter key is deleted, historic audit rows preserve api_key_name and api_key_prefix
```

### REQ-017 WebUI Login, Reverse-Proxy Subpath Signing & Unified `.identity-pill`
The Vanilla HTML/CSS/JS SPA served from `/` shall authenticate via client-side WebCrypto/pure-JS `CANONICAL_V1` signing, support both path-stripping (`/api`) and prefix-preserving (`/<prefix>/api`) reverse proxies via `#login-api-base`, display `#current-key-tier` with unified `.identity-pill`, and hide Master/Key tabs for unprivileged keys.
```gherkin
Given the WebUI loaded in a headless Chromium browser directly and under a subpath override
When the operator signs in with Master or scoped credentials
Then #dashboard-container becomes visible, #current-key-tier renders as a single .identity-pill, and tab visibility reflects caller scopes
And invalid credentials surface an error inside #login-error without crashing the UI
```

### REQ-018 WebUI Full Tab Workflows, Unified Rule Modal, Breeze Dark Parity & Zero-Overflow Viewports
The WebUI shall support end-to-end operator workflows across Interfaces & Zones (including a unified, need-oriented rule creation/edit modal `#zone-rule-modal` switching dynamically between Host Port / Local Redirect, DNAT to Host, and NAT to Docker Container with live `firewall.settings` syntax preview), Docker & Containers, Special Rules (3-stage validator + helper insertion), Blocklists, Deploy & Hook, API Keys (create + one-line ellipsis secret reveal + delete), System Settings, and Audit Logs (6 columns, 5 filters) with comfortable adaptive Breeze Dark elevated modals (`#383e45`/`#565b63`, `width: min(94vw, 820px)`–`880px`, `calc(100vw - 2rem)`, `×`/`Escape` close), transform-free transitions, zero inline styles, zero JS console/page errors, and zero horizontal overflow on desktop (`1440x900`) and mobile (`390x844`).
```gherkin
Given a signed-in Master operator in headless Chromium across desktop (1440x900) and mobile (390x844)
When the operator navigates every tab, opens/closes key and zone/docker/blocklist modals, switches between Host, DNAT, and Docker modes inside #zone-rule-modal, validates special rules, triggers generate preview, and filters audit logs
Then #zone-rule-modal renders comfortably wide on desktop (>= 700px) and updates #zr-kind/#zr-value live for each mode
And document.documentElement.scrollWidth <= window.innerWidth on all checked views
And zero uncaught exceptions, zero console errors, and zero HTTP >= 500 responses occur
```
