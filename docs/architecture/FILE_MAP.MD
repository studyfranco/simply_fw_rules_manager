# File Map (`simply_fw_rules_manager`)

```text
simply_fw_rules_manager/
├── AGENT.MD                      # Architectural instructions & security invariants
├── Cargo.toml                    # Rust 2024 crate manifest
├── Dockerfile                    # Multi-stage container build
├── README.md                     # User & deployment documentation
├── docker-compose.yml            # Container orchestration manifest
├── ansible/                      # Debian/Docker/Systemd ecosystem deployment suite
├── docs/
│   ├── INDEX.md                  # Role-based documentation index
│   ├── architecture/
│   │   └── FILE_MAP.MD           # Repository file structure (this file)
│   ├── contracts/
│   │   ├── API_REFERENCE.md      # Complete REST API contract
│   │   ├── RBAC_MODEL.md         # Authentication & authorization specification
│   │   ├── SCHEMA.MD             # Database schema documentation
│   │   └── UI_CONTRACT.md        # WebUI KDE Breeze Dark DOM/UX contract
│   └── specs/
│       ├── FEATURES.md           # STDD v1.3.0 REQ-XXX + Gherkin feature spec
│       └── GOALS.md              # Mission, isolation boundaries & doc hygiene
├── example/                      # Production reference configurations
│   ├── INDEX.md                  # Detailed index of MainServ, Serv1, Serv2 & Ansible playbooks
│   ├── MainServ/                 # MainServ /etc/firewall, Docker stacks & fail2ban configs
│   ├── Serv1/                    # Serv1 simply_firewall stack & production SQLite DBs
│   ├── Serv2/                    # Serv2 fail2ban & CrowdSec bouncer configs
│   └── serverInstallation/       # Ansible roles for server & firewall deployment
├── scripts/
│   ├── pre_push.sh               # Local parity gate (fmt, clippy, workspace tests, audit, STDD)
│   ├── test_e2e.sh               # Live full-stack E2E verification script
│   └── verify_req_traceability.sh # AST bidirectional REQ-XXX <-> tests_blackbox gate
├── scripts_etc/                  # Refactored firewall engine scripts
│   ├── firewall                  # Main netfilter/ipset orchestrator
│   ├── firewall.set.ip           # Atomic ipset loader (restore -!)
│   └── firewall.tools            # Immutable system constants & generic Docker/iptables helpers
├── src/
│   ├── main.rs                   # Tokio runtime entrypoint & graceful shutdown
│   ├── lib.rs                    # Axum router assembly & middleware stack
│   ├── config.rs                 # Environment configuration loader
│   ├── crypto.rs                 # XChaCha20-Poly1305 SecretCipher (enc:v1:...)
│   ├── db.rs                     # SeaORM connection pool & SQLite Immediate tx setup
│   ├── error.rs                  # Centralized ApiError -> HTTP status mapper
│   ├── extract.rs                # Rejecting Json/Query/Path extractors
│   ├── master.rs                 # Master API key & initial /example import seeding
│   ├── middleware.rs             # CANONICAL_V1 HMAC-SHA256 + ReplayGuard + IP binding
│   ├── replay.rs                 # Bounded nonce cache within ±300s timestamp window
│   ├── state.rs                  # Shared AppState
│   ├── importer.rs               # Parser & refactorer for firewall.settings/.rules.special/.get.list
│   ├── docker.rs                 # Docker Engine client (Unix socket & HTTP/TCP)
│   ├── validator.rs              # 3-stage checker (bash -n, shellcheck, variable resolution)
│   ├── generator.rs              # Dynamic file generator & atomic disk writer
│   ├── hook_client.rs            # Signed CANONICAL_V1 client for simply_hook_executor
│   ├── api/
│   │   ├── mod.rs                # Route handlers re-export & /health,/ready probes
│   │   ├── audit.rs              # GET /api/audit + AuditLog writer
│   │   ├── blocklists.rs         # CRUD + live URL tester /api/firewall/blocklists
│   │   ├── deploy.rs             # Preview, Import, Generate, Reload & Update Containers
│   │   ├── docker.rs             # GET /api/docker/discovery
│   │   ├── keys.rs               # CRUD /api/keys
│   │   ├── settings.rs           # CRUD /api/firewall/settings, /zones, /docker-rules
│   │   ├── special_rules.rs      # GET/PUT/POST /api/firewall/special-rules
│   │   └── system.rs             # GET /api/system/settings (Master introspection)
│   ├── entities/                 # SeaORM 2.0 entity models
│   └── migration/                # SQL-agnostic SeaORM migrations
├── static/
│   ├── index.html                # Single-Page Application shell (KDE Breeze Dark)
│   ├── style.css                 # Unified ecosystem stylesheet + code editor & status badges
│   └── app.js                    # Vanilla ES6 SPA client with WebCrypto HMAC signing
├── tests/
│   ├── api_integration.rs        # End-to-end API, validator, generator & hook client tests
│   ├── db_benchmark_tests.rs     # Multi-backend DB index/benchmark integration tests
│   ├── migration_indexes.rs      # SeaORM index & migration verification tests
│   └── source_hygiene.rs         # AST JS syntax, DOM ID, raw-SQL, doc hygiene & audit tests
└── tests_blackbox/               # Strictly black-box STDD @req acceptance & CDP browser suite
```
