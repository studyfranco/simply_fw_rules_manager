"use strict";

/* ---------------------------------------------------------------------- *
 * Pure-JS SHA-256 / HMAC-SHA256 fallback for plain-HTTP LAN deployments.
 * ---------------------------------------------------------------------- */

function sha256Bytes(bytes) {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

  const bitLen = bytes.length * 8;
  const withOne = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
  withOne.set(bytes);
  withOne[bytes.length] = 0x80;
  const dv = new DataView(withOne.buffer);
  dv.setUint32(withOne.length - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(withOne.length - 4, bitLen >>> 0, false);

  const w = new Uint32Array(64);
  for (let offset = 0; offset < withOne.length; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => odv.setUint32(i * 4, v, false));
  return out;
}

function hmacSha256Fallback(keyBytes, messageBytes) {
  const blockSize = 64;
  let k = keyBytes.length > blockSize ? sha256Bytes(keyBytes) : keyBytes;
  const padded = new Uint8Array(blockSize);
  padded.set(k);
  const oKeyPad = new Uint8Array(blockSize);
  const iKeyPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    oKeyPad[i] = padded[i] ^ 0x5c;
    iKeyPad[i] = padded[i] ^ 0x36;
  }
  const inner = new Uint8Array(blockSize + messageBytes.length);
  inner.set(iKeyPad);
  inner.set(messageBytes, blockSize);
  const innerHash = sha256Bytes(inner);
  const outer = new Uint8Array(blockSize + 32);
  outer.set(oKeyPad);
  outer.set(innerHash, blockSize);
  return sha256Bytes(outer);
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const keyBytes = enc.encode(secret);
  const msgBytes = enc.encode(message);
  let digestBytes;
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const sig = await globalThis.crypto.subtle.sign("HMAC", cryptoKey, msgBytes);
    digestBytes = new Uint8Array(sig);
  } else {
    digestBytes = hmacSha256Fallback(keyBytes, msgBytes);
  }
  return Array.from(digestBytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function detectMountPrefix() {
  let p = window.location.pathname || "/";
  if (p.endsWith("/index.html")) p = p.slice(0, -"/index.html".length);
  if (p.endsWith("/")) p = p.slice(0, -1);
  return p;
}

function normalizeSigningBase(rawOverride) {
  if (!rawOverride) return "";
  let s = rawOverride.trim();
  if (!s) return "";
  if (!s.startsWith("/")) s = "/" + s;
  while (s.endsWith("/")) s = s.slice(0, -1);
  if (s === "/api") return "";
  if (s.endsWith("/api")) s = s.slice(0, -"/api".length);
  return s;
}

const USED_TS_STORAGE_KEY = "simply_fw_rules_manager_used_ts_v1";
const TS_LOOKBACK_SECS = 280;
const TS_JITTER_SECS = 240;
const TS_STEP_PRIME = 31;

function randomInt(maxExclusive) {
  if (maxExclusive <= 1) return 0;
  if (globalThis.crypto && globalThis.crypto.getRandomValues) {
    const arr = new Uint32Array(1);
    globalThis.crypto.getRandomValues(arr);
    return arr[0] % maxExclusive;
  }
  return Math.floor(Math.random() * maxExclusive);
}

function usedTsBucket(apiKey, sigKey) {
  const bytes = new TextEncoder().encode(`${apiKey}\n${sigKey}`);
  const digest = sha256Bytes(bytes);
  return Array.from(digest.slice(0, 8), (b) => b.toString(16).padStart(2, "0")).join("");
}

function loadPrunedUsedTsStore(minTs, maxTs) {
  try {
    const raw = localStorage.getItem(USED_TS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const cleaned = {};
    for (const [bucket, list] of Object.entries(parsed)) {
      if (!Array.isArray(list)) continue;
      const valid = list.filter((ts) => Number.isInteger(ts) && ts >= minTs && ts <= maxTs);
      if (valid.length > 0) cleaned[bucket] = valid;
    }
    return cleaned;
  } catch {
    return {};
  }
}

function saveUsedTsStore(store) {
  try {
    const entries = Object.entries(store);
    const bounded = entries.length > 64 ? Object.fromEntries(entries.slice(entries.length - 64)) : store;
    localStorage.setItem(USED_TS_STORAGE_KEY, JSON.stringify(bounded));
  } catch {
    // Ignore storage quota / private mode errors
  }
}

class ApiClient {
  constructor(apiKey, signingSecret, apiBaseOverride) {
    this.apiKey = apiKey;
    this.signingSecret = signingSecret;
    this.requestBase = detectMountPrefix();
    this.signingBase = normalizeSigningBase(apiBaseOverride);
    this._usedTsByKey = new Map();
    this._sessionOffset = randomInt(TS_JITTER_SECS + 1);
  }

  _nextTimestamp(sigKey) {
    const wallSec = Math.floor(Date.now() / 1000);
    const minTs = wallSec - TS_LOOKBACK_SECS;
    const span = TS_LOOKBACK_SECS + 1;

    for (const [key, set] of this._usedTsByKey.entries()) {
      for (const existingTs of set) {
        if (existingTs < minTs || existingTs > wallSec) {
          set.delete(existingTs);
        }
      }
      if (set.size === 0) this._usedTsByKey.delete(key);
    }

    let used = this._usedTsByKey.get(sigKey);
    if (!used) {
      used = new Set();
      this._usedTsByKey.set(sigKey, used);
    }

    const bucket = usedTsBucket(this.apiKey, sigKey);
    const store = loadPrunedUsedTsStore(minTs, wallSec);
    if (Array.isArray(store[bucket])) {
      for (const prevTs of store[bucket]) {
        used.add(prevTs);
      }
    }

    let ts = wallSec - (this._sessionOffset % span);
    for (let attempt = 0; attempt < span; attempt++) {
      const candidate = wallSec - ((this._sessionOffset + attempt * TS_STEP_PRIME) % span);
      if (!used.has(candidate)) {
        ts = candidate;
        break;
      }
    }

    used.add(ts);
    store[bucket] = Array.from(used);
    saveUsedTsStore(store);
    return ts;
  }

  async request(method, path, bodyObj, isRetry = false) {
    const body = bodyObj === undefined ? "" : JSON.stringify(bodyObj);
    const sigKey = `${method}\n${this.signingBase}${path}\n${body}`;
    const timestamp = String(this._nextTimestamp(sigKey));
    const canonical = `${method}\n${this.signingBase}${path}\n${timestamp}\n${body}`;
    const sigHex = await hmacSha256Hex(this.signingSecret, canonical);

    const headers = {
      "X-API-Key": this.apiKey,
      "X-Timestamp": timestamp,
      "X-Signature-256": "sha256=" + sigHex,
    };
    if (bodyObj !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    const res = await fetch(this.requestBase + path, {
      method,
      headers,
      body: bodyObj === undefined ? undefined : body,
    });

    if (res.status === 204) return null;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const errMsg = data.error || `HTTP ${res.status}`;
      if (res.status === 401 && !isRetry && (errMsg.includes("already been used") || errMsg.includes("already used") || errMsg.includes("timestamp"))) {
        await new Promise(r => setTimeout(r, 1100));
        return this.request(method, path, bodyObj, true);
      }
      const err = new Error(errMsg);
      err.status = res.status;
      err.validation = data.validation || null;
      throw err;
    }
    return data;
  }

  get(path) { return this.request("GET", path); }
  post(path, body) { return this.request("POST", path, body === undefined ? {} : body); }
  put(path, body) { return this.request("PUT", path, body); }
  patch(path, body) { return this.request("PATCH", path, body); }
  del(path) { return this.request("DELETE", path); }
}

/* ---------------------------------------------------------------------- *
 * Application state & helpers
 * ---------------------------------------------------------------------- */

let client = null;
let me = null;
let activeTab = "settings";
let cachedDockerDiscovery = null;
let cachedSettings = null;
let cachedZoneRules = [];
let cachedDockerRules = [];
let cachedBlocklistsData = { items: [], script_preview: "" };
let cachedSpecialRulesData = null;
let cachedKeys = [];
let zoneFilterState = "";

function setVal(id, value) {
  const el = document.getElementById(id);
  if (el) el.value = value ?? "";
}

function getTrimmed(id) {
  return (document.getElementById(id)?.value || "").trim();
}

function showLoginError(message) {
  const errEl = document.getElementById("login-error");
  if (!errEl) return;
  errEl.textContent = message || "";
  errEl.classList.toggle("hidden", !message);
}

async function submitAndRefresh({ action, successMessage, errorPrefix = "Erreur: ", close, refresh, onSuccess }) {
  try {
    const result = await action();
    if (successMessage) toast(successMessage, "success");
    if (close) close();
    if (refresh) await refresh();
    if (onSuccess) onSuccess(result);
    return result;
  } catch (err) {
    toast(errorPrefix + err.message, "error");
    return null;
  }
}

function bindEntityModalForm(formId, { endpoint, existing, buildPayload, successMessage, close, refresh }) {
  document.getElementById(formId)?.addEventListener("submit", (e) => {
    e.preventDefault();
    const payload = buildPayload();
    submitAndRefresh({
      action: () => (existing ? client.put(`${endpoint}/${existing.id}`, payload) : client.post(endpoint, payload)),
      successMessage,
      close,
      refresh,
    });
  });
}

function ensurePanelShell(panel, permKey, buildHtml) {
  if (panel.dataset.permKey === permKey && panel.firstElementChild) return false;
  panel.innerHTML = buildHtml();
  panel.dataset.permKey = permKey;
  return true;
}

function bindPanelDelegation(panel, { onClick, onSubmit, onInput, onChange, onKeydown }) {
  if (!panel || panel.dataset.delegated) return;
  panel.dataset.delegated = "1";
  if (onClick) panel.addEventListener("click", onClick);
  if (onSubmit) panel.addEventListener("submit", onSubmit);
  if (onInput) panel.addEventListener("input", onInput);
  if (onChange) panel.addEventListener("change", onChange);
  if (onKeydown) panel.addEventListener("keydown", onKeydown);
}

function renderToggleBadge(enabled, canEdit, dataAttr, id) {
  if (canEdit) {
    return `<button type="button" class="badge badge-toggle ${enabled ? "badge-running" : "badge-stopped"}" ${dataAttr}="${escapeHtml(id)}" title="Cliquer pour activer/désactiver en 1 clic">${enabled ? "OUI" : "NON"}</button>`;
  }
  return `<span class="badge ${enabled ? "badge-running" : "badge-stopped"}">${enabled ? "OUI" : "NON"}</span>`;
}

function updateDockerDatalists(containersId, networksId, docker) {
  const cEl = document.getElementById(containersId);
  if (cEl) {
    cEl.innerHTML = (docker.containers || [])
      .map((c) => `<option value="${escapeHtml(c.name)}">${escapeHtml(c.name)} (${escapeHtml(c.state)})</option>`)
      .join("");
  }
  const nEl = document.getElementById(networksId);
  if (nEl) {
    nEl.innerHTML = (docker.networks || [])
      .map((n) => `<option value="${escapeHtml(n.name)}">${escapeHtml(n.name)}</option>`)
      .join("");
  }
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function toast(message, kind = "info") {
  const container = document.getElementById("toast-container");
  if (!container) return;
  const el = document.createElement("div");
  el.className = `toast toast-${kind} visible`;
  if (kind === "error") el.setAttribute("role", "alert");
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.classList.remove("visible"), 4200);
  setTimeout(() => el.remove(), 4500);
}

function statusBadge(status) {
  const s = (status || "unknown").toLowerCase();
  if (s === "running") return `<span class="badge badge-running">RUNNING</span>`;
  if (s === "stopped" || s === "exited") return `<span class="badge badge-stopped">STOPPED</span>`;
  if (s === "missing") return `<span class="badge badge-missing">MISSING</span>`;
  return `<span class="badge badge-unknown">${escapeHtml(s.toUpperCase())}</span>`;
}

function linesToArray(text) {
  return String(text || "")
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function arrayToLines(arr) {
  return Array.isArray(arr) ? arr.join("\n") : "";
}

/* ---------------------------------------------------------------------- *
 * Session & Login
 * ---------------------------------------------------------------------- */

document.getElementById("login-api-base").value =
  localStorage.getItem("simply_fw_rules_manager_api_base") || "";

const SESSION_STORAGE_KEY_PREFIX = "simply_fw_rules_manager_session_";

function saveSessionCredentials(apiKey, signingSecret) {
  try {
    sessionStorage.setItem(SESSION_STORAGE_KEY_PREFIX + "api_key", apiKey);
    sessionStorage.setItem(SESSION_STORAGE_KEY_PREFIX + "signing_secret", signingSecret);
  } catch {
    // Ignore storage quota / private mode errors
  }
}

function loadSessionCredentials() {
  try {
    const apiKey = sessionStorage.getItem(SESSION_STORAGE_KEY_PREFIX + "api_key");
    const signingSecret = sessionStorage.getItem(SESSION_STORAGE_KEY_PREFIX + "signing_secret");
    return apiKey && signingSecret ? { apiKey, signingSecret } : null;
  } catch {
    return null;
  }
}

function clearSessionCredentials() {
  try {
    sessionStorage.removeItem(SESSION_STORAGE_KEY_PREFIX + "api_key");
    sessionStorage.removeItem(SESSION_STORAGE_KEY_PREFIX + "signing_secret");
  } catch {
    // Ignore
  }
}

const TAB_ORDER = [
  "settings",
  "docker",
  "special-rules",
  "blocklists",
  "deploy",
  "keys",
  "system-settings",
  "audit-logs",
];

function canAccessTab(profile, tab) {
  if (!profile) return false;
  if (profile.is_master) return true;
  switch (tab) {
    case "settings":
    case "docker":
      return Boolean(profile.can_manage_settings);
    case "special-rules":
      return Boolean(profile.can_manage_special_rules);
    case "blocklists":
      return Boolean(profile.can_manage_blocklists);
    case "deploy":
      return Boolean(profile.can_deploy_and_reload || profile.can_manage_settings);
    case "keys":
      return Boolean(profile.can_manage_keys);
    case "system-settings":
    case "audit-logs":
      return false;
    default:
      return false;
  }
}

function firstPermittedTab(profile) {
  return TAB_ORDER.find((tab) => canAccessTab(profile, tab)) || null;
}

function setActiveTab(tab) {
  activeTab = tab;
  document.querySelectorAll(".tab-btn").forEach((b) => {
    const isMatch = b.dataset.tab === tab;
    b.classList.toggle("active", isMatch);
    b.setAttribute("aria-selected", isMatch ? "true" : "false");
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === "tab-" + tab);
  });
}

function syncHeaderAndTabs(profile) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.classList.toggle("hidden", !canAccessTab(profile, btn.dataset.tab));
  });
  document.getElementById("header-generate-apply-btn")?.classList.toggle(
    "hidden",
    !(profile?.is_master || profile?.can_deploy_and_reload)
  );
}

function describeTier(profile) {
  if (profile.is_master) return { tier: "master", label: "MASTER", title: "The Master key: full access, unique, and pinned at startup." };
  if (profile.can_manage_keys) return { tier: "parent", label: "PARENT", title: "A Parent key: may create Daughter keys, but cannot grant global scopes (R4)." };
  return { tier: "daughter", label: "DAUGHTER", title: "A Daughter key: no key management." };
}

async function attemptSignIn(apiKey, signingSecret) {
  const apiBase = document.getElementById("login-api-base").value.trim();
  localStorage.setItem("simply_fw_rules_manager_api_base", apiBase);

  const nextClient = new ApiClient(apiKey, signingSecret, apiBase);
  const profile = await nextClient.get("/api/auth/me");
  client = nextClient;
  me = profile;
  saveSessionCredentials(apiKey, signingSecret);

  const tier = describeTier(me);
  const badge = document.getElementById("current-key-tier");
  if (badge) {
    badge.replaceChildren();
    const dot = document.createElement("span");
    dot.className = "identity-pill-dot";
    const tierSpan = document.createElement("span");
    tierSpan.textContent = tier.label;
    badge.appendChild(dot);
    badge.appendChild(tierSpan);
    if (me.name) {
      const nameSpan = document.createElement("span");
      nameSpan.className = "identity-pill-name";
      nameSpan.textContent = me.name;
      badge.appendChild(nameSpan);
    }
    badge.title = tier.title;
    badge.className = `identity-pill identity-pill-${tier.tier}`;
  }

  syncHeaderAndTabs(me);
  const initialTab = firstPermittedTab(me) || "settings";
  setActiveTab(initialTab);

  showLoginError("");
  await loadTab(activeTab);
  document.getElementById("login-screen").classList.add("hidden");
  document.getElementById("dashboard-container").classList.remove("hidden");
}

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const submitBtn = e.currentTarget.querySelector('button[type="submit"]');
  const apiKey = getTrimmed("login-api-key");
  const signingSecret = getTrimmed("login-signing-secret");
  showLoginError("");
  if (submitBtn) submitBtn.disabled = true;
  try {
    await attemptSignIn(apiKey, signingSecret);
  } catch (err) {
    showLoginError("Authentication failed: " + err.message);
  } finally {
    if (submitBtn) submitBtn.disabled = false;
  }
});

const onLogout = () => {
  clearSessionCredentials();
  client = null;
  me = null;
  cachedDockerDiscovery = null;
  cachedSettings = null;
  cachedZoneRules = [];
  cachedDockerRules = [];
  cachedBlocklistsData = { items: [], script_preview: "" };
  cachedSpecialRulesData = null;
  cachedKeys = [];
  currentEditingKey = null;
  zoneFilterState = "";
  window._zoneSearchQuery = "";
  window._dockerSearchQuery = "";
  window._blocklistSearchQuery = "";
  auditFilterState = { action: "", client_ip: "", api_key: "", since: "", until: "", page: 1, limit: 50 };
  lastAuditLogCount = 0;

  ["zone-rule-modal", "docker-rule-modal", "blocklist-modal", "create-key-modal", "secret-reveal-modal"].forEach((id) => {
    const modal = document.getElementById(id);
    if (modal?._activeClose) {
      modal._activeClose();
    } else {
      modal?.classList.add("hidden");
    }
  });

  ["tab-settings", "tab-docker", "tab-special-rules", "tab-blocklists", "tab-deploy", "tab-keys"].forEach((id) => {
    const panel = document.getElementById(id);
    if (panel) {
      panel.replaceChildren();
      delete panel.dataset.permKey;
    }
  });

  const sysGrid = document.getElementById("system-settings-grid");
  if (sysGrid) {
    sysGrid.innerHTML = '<div class="text-muted text-sm">Loading system configuration...</div>';
  }
  ["audit-action-filter", "audit-ip-filter", "audit-key-filter", "audit-since-filter", "audit-until-filter"].forEach((id) => {
    setVal(id, "");
  });
  const auditTbody = document.getElementById("audit-logs-table-body");
  if (auditTbody) {
    auditTbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">Loading data...</td></tr>';
  }
  const auditPage = document.getElementById("audit-page-indicator");
  if (auditPage) auditPage.textContent = "Page 1";
  const prevBtn = document.getElementById("audit-btn-prev");
  if (prevBtn) prevBtn.disabled = true;
  const nextBtn = document.getElementById("audit-btn-next");
  if (nextBtn) nextBtn.disabled = true;

  const badge = document.getElementById("current-key-tier");
  if (badge) {
    badge.replaceChildren();
    badge.className = "identity-pill";
    badge.title = "Your key's RBAC identity";
  }

  syncHeaderAndTabs(null);
  setActiveTab("settings");
  showLoginError("");
  document.getElementById("dashboard-container").classList.add("hidden");
  document.getElementById("login-screen").classList.remove("hidden");
};
document.getElementById("logout-btn")?.addEventListener("click", onLogout);

const onRefresh = () => {
  if (!client || !me) return;
  loadTab(activeTab);
};
document.getElementById("refresh-btn")?.addEventListener("click", onRefresh);

function notifyGenerateAndReload(res) {
  const count = Array.isArray(res?.files_written) ? res.files_written.length : 0;
  const hr = res?.hook_result;
  if (!hr) {
    toast(`Fichiers générés (${count} fichiers)`, "info");
    return;
  }
  const hookName = hr.hook_name || "hook";
  const statusCode = hr.status_code ?? "?";
  const is2xx = typeof hr.status_code === "number" && hr.status_code >= 200 && hr.status_code < 300;
  const isOk = Boolean(hr.success || is2xx) && hr.success !== false && (hr.status_code === undefined || is2xx);
  if (isOk) {
    toast(`Généré (${count} fichiers) & appliqué via '${hookName}' (HTTP ${statusCode})`, "success");
  } else {
    toast(`Généré (${count} fichiers) mais erreur hook '${hookName}' (HTTP ${statusCode})`, "error");
  }
}

document.getElementById("header-generate-apply-btn")?.addEventListener("click", async () => {
  try {
    const res = await client.post("/api/firewall/generate-and-reload");
    notifyGenerateAndReload(res);
    if (activeTab === "deploy") await renderDeployTab();
  } catch (err) {
    toast("Erreur Generate & Apply: " + err.message, "error");
  }
});

// Key Modal & Secret Reveal Event Listeners
document.getElementById("key-editor-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  const existing = currentEditingKey;
  const isMasterTarget = Boolean(existing?.is_master);
  const modal = document.getElementById("create-key-modal");
  const close = () => modal?._activeClose?.();
  const masterScopes = me?.is_master ? {
    can_manage_keys: document.getElementById("kf-manage-keys")?.checked || false,
    can_manage_settings: document.getElementById("kf-manage-settings")?.checked || false,
    can_manage_special_rules: document.getElementById("kf-manage-special")?.checked || false,
    can_manage_blocklists: document.getElementById("kf-manage-blocklists")?.checked || false,
    can_deploy_and_reload: document.getElementById("kf-deploy")?.checked || false,
  } : {};

  if (existing) {
    const payload = {
      bound_ips: getTrimmed("kf-bound-ips"),
      ...(!isMasterTarget ? { name: getTrimmed("kf-name"), ...masterScopes } : {}),
    };
    submitAndRefresh({
      action: () => client.put(`/api/keys/${existing.id}`, payload),
      successMessage: "API key updated",
      errorPrefix: "Save key failed: ",
      close,
      refresh: renderKeysTab,
    });
  } else {
    const payload = {
      name: getTrimmed("kf-name"),
      bound_ips: getTrimmed("kf-bound-ips") || null,
      ...masterScopes,
    };
    submitAndRefresh({
      action: () => client.post("/api/keys", payload),
      errorPrefix: "Save key failed: ",
      close,
      refresh: renderKeysTab,
      onSuccess: (res) => showIssuedSecretBanner("API Key Created", res.raw_key || res.api_key, res.signing_secret),
    });
  }
});

[
  ["btn-copy-secret-key", "secret-reveal-key-val"],
  ["btn-copy-secret-val", "secret-reveal-secret-val"],
].forEach(([btnId, valId]) => {
  document.getElementById(btnId)?.addEventListener("click", () => {
    const text = document.getElementById(valId)?.textContent;
    const btn = document.getElementById(btnId);
    if (!text || !btn) return;
    Promise.resolve(navigator.clipboard?.writeText(text)).catch(() => {});
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = "Copy"; }, 1500);
  });
});
window.addEventListener("scroll", () => {
  document.getElementById("top-bar")?.classList.toggle("stuck", window.scrollY > 4);
}, { passive: true });

/* ---------------------------------------------------------------------- *
 * Tab Navigation
 * ---------------------------------------------------------------------- */

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    if (!client || !me) return;
    const tab = btn.dataset.tab;
    setActiveTab(tab);
    loadTab(tab);
  });
});

async function loadTab(tab) {
  if (!client || !me) return;
  try {
    if (tab === "settings") await renderSettingsTab();
    else if (tab === "docker") await renderDockerTab();
    else if (tab === "special-rules") await renderSpecialRulesTab();
    else if (tab === "blocklists") await renderBlocklistsTab();
    else if (tab === "deploy") await renderDeployTab();
    else if (tab === "keys") await renderKeysTab();
    else if (tab === "system-settings") await renderSystemSettingsTab();
    else if (tab === "audit-logs") await renderAuditLogsTab();
  } catch (err) {
    toast("Erreur chargement onglet: " + err.message, "error");
  }
}

/* ---------------------------------------------------------------------- *
 * Tab 1: Interfaces, GeoIP, IPAutor & Zone Rules (firewall.settings)
 * ---------------------------------------------------------------------- */

function ensureSettingsDelegation(panel) {
  bindPanelDelegation(panel, {
    onChange: (e) => {
      if (e.target.id === "zone-filter-select") {
        zoneFilterState = e.target.value;
        renderZoneRulesTbody();
      }
    },
    onInput: (e) => {
      if (e.target.id === "zone-search-input") {
        window._zoneSearchQuery = e.target.value;
        renderZoneRulesTbody();
      }
    },
    onSubmit: (e) => {
      if (e.target.id !== "settings-network-form") return;
      e.preventDefault();
      if (!(me?.is_master || me?.can_manage_settings)) return;
      const dhcpMap = {};
      for (const line of linesToArray(document.getElementById("cfg-inter-dhcp").value)) {
        dhcpMap[line] = true;
      }
      submitAndRefresh({
        action: () => client.put("/api/firewall/settings", {
          main_inter: getTrimmed("cfg-main-inter"),
          inter_out: linesToArray(document.getElementById("cfg-inter-out").value),
          interface_to_go_outside: linesToArray(document.getElementById("cfg-inter-outside").value),
          intern_interface_have_access_as_local: linesToArray(document.getElementById("cfg-inter-intern-local").value),
          interface_local: linesToArray(document.getElementById("cfg-inter-local").value),
          interface_with_dhcp: dhcpMap,
          interface_with_no_rules: linesToArray(document.getElementById("cfg-inter-norules").value),
          ip_autor: linesToArray(document.getElementById("cfg-ip-autor").value),
          ip_autor_dnat_port_tcp: linesToArray(document.getElementById("cfg-ip-autor-dnat-tcp").value),
          ip_autor_dnat_port_udp: linesToArray(document.getElementById("cfg-ip-autor-dnat-udp").value),
          country_open_port: getTrimmed("cfg-country-open"),
          blocked_country: getTrimmed("cfg-blocked-country"),
          blocked_country_2: getTrimmed("cfg-blocked-country-2"),
        }),
        successMessage: "Paramètres réseau sauvegardés",
        errorPrefix: "Erreur sauvegarde: ",
        refresh: renderSettingsTab,
      });
    },
    onClick: (e) => {
      if (!(me?.is_master || me?.can_manage_settings)) return;
      if (e.target.closest("#btn-new-zone-rule")) {
        showZoneRuleForm(null);
        return;
      }
      const toggleBtn = e.target.closest("[data-toggle-zone]");
      if (toggleBtn) {
        const rule = cachedZoneRules.find((r) => r.id === toggleBtn.dataset.toggleZone);
        if (!rule) return;
        submitAndRefresh({
          action: () => client.put("/api/firewall/zones/" + rule.id, {
            zone: rule.zone,
            rule_kind: rule.rule_kind,
            value: rule.value,
            enabled: !rule.enabled,
            comment: rule.comment || null,
            sort_order: Number.isFinite(Number(rule.sort_order)) ? Number(rule.sort_order) : 0,
          }),
          successMessage: rule.enabled ? "Règle désactivée" : "Règle activée",
          errorPrefix: "Erreur bascule: ",
          refresh: refreshZoneRules,
        });
        return;
      }
      const editBtn = e.target.closest("[data-edit-zone]");
      if (editBtn) {
        const rule = cachedZoneRules.find((r) => r.id === editBtn.dataset.editZone);
        if (rule) showZoneRuleForm(rule);
        return;
      }
      const delBtn = e.target.closest("[data-delete-zone]");
      if (delBtn && confirm("Supprimer cette règle de zone ?")) {
        submitAndRefresh({
          action: () => client.del("/api/firewall/zones/" + delBtn.dataset.deleteZone),
          successMessage: "Règle supprimée",
          errorPrefix: "Erreur suppression: ",
          refresh: refreshZoneRules,
        });
      }
    },
  });
}

function renderZoneRulesTbody() {
  const canEdit = me?.is_master || me?.can_manage_settings;
  const allOpt = document.querySelector('#zone-filter-select option[value=""]');
  if (allOpt) allOpt.textContent = `Toutes les zones (${cachedZoneRules.length})`;

  const q = (window._zoneSearchQuery || "").toLowerCase();
  const filteredZones = cachedZoneRules.filter((r) => {
    if (zoneFilterState && r.zone !== zoneFilterState) return false;
    if (q) {
      const hay = `${r.zone} ${r.rule_kind} ${r.value} ${r.container_name || ""} ${r.comment || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const tbody = document.getElementById("zone-rules-tbody");
  if (tbody) {
    tbody.innerHTML = filteredZones.length
      ? filteredZones.map((r) => renderZoneRuleRow(r, canEdit)).join("")
      : `<tr><td colspan="8" class="empty-state">Aucune règle pour ce filtre.</td></tr>`;
  }
}

async function refreshZoneRules() {
  cachedZoneRules = await client.get("/api/firewall/zones");
  renderZoneRulesTbody();
}

async function renderSettingsTab() {
  const panel = document.getElementById("tab-settings");
  if (!panel) return;
  if (!canAccessTab(me, "settings")) {
    panel.innerHTML = '<section class="card"><p class="empty-state">Aucune permission de gestion réseau/pare-feu accordée à cette clé API (<code>can_manage_settings</code> requise).</p></section>';
    delete panel.dataset.permKey;
    return;
  }
  ensureSettingsDelegation(panel);
  const [settings, zoneRules, docker] = await Promise.all([
    client.get("/api/firewall/settings"),
    client.get("/api/firewall/zones"),
    client.get("/api/docker/discovery"),
  ]);
  cachedSettings = settings;
  cachedZoneRules = zoneRules;
  cachedDockerDiscovery = docker;

  const canEdit = Boolean(me?.is_master || me?.can_manage_settings);
  const dhcpLines = Object.entries(settings.interface_with_dhcp || {})
    .filter(([, enabled]) => enabled)
    .map(([iface]) => iface)
    .join("\n");

  const rebuilt = ensurePanelShell(panel, String(canEdit), () => `
    <datalist id="dl-containers"></datalist>
    <datalist id="dl-networks"></datalist>

    <section class="card">
      <form id="settings-network-form">
        <div class="list-header">
          <div>
            <h2>Interfaces Réseau, IPs de Confiance (IPAutor) &amp; GeoIP (<code>firewall.settings</code>)</h2>
            <p class="subtitle">Configuration globale des interfaces hôte, listes blanches IP/DNAT et filtrage GeoIP.</p>
          </div>
          ${canEdit ? `<button type="submit" class="btn btn-primary">Sauvegarder les Paramètres Réseau &amp; GeoIP</button>` : ""}
        </div>
        <div class="grid-3">
          <div class="form-group">
            <label for="cfg-main-inter">Interface Principale Externe (<code>mainInter</code>)</label>
            <input type="text" id="cfg-main-inter" class="input-field font-mono" required>
          </div>
          <div class="form-group">
            <label for="cfg-country-open">Pays Autorisés Zone Open (<code>countryOpenPort</code>, ex: <code>FR,CH</code>)</label>
            <input type="text" id="cfg-country-open" class="input-field font-mono">
          </div>
          <div class="form-group">
            <label for="cfg-blocked-country">Pays Bloqués 1 &amp; 2 (<code>blockedCountry</code> / <code>blockedCountry2</code>)</label>
            <div class="inline-pair">
              <input type="text" id="cfg-blocked-country" class="input-field font-mono" placeholder="blockedCountry">
              <input type="text" id="cfg-blocked-country-2" class="input-field font-mono" placeholder="blockedCountry2" aria-label="Pays bloqué 2 (blockedCountry2)">
            </div>
          </div>
          <div class="form-group">
            <label for="cfg-inter-out">Interfaces Sortantes (<code>INTEROut</code>: <code>iface;ipv4;ipv6</code>)</label>
            <textarea id="cfg-inter-out" class="input-field font-mono" rows="2"></textarea>
          </div>
          <div class="form-group">
            <label for="cfg-inter-outside">Interfaces Accès Sortant NAT (<code>interfaceToGoOutSide</code>)</label>
            <textarea id="cfg-inter-outside" class="input-field font-mono" rows="2"></textarea>
          </div>
          <div class="form-group">
            <label for="cfg-inter-intern-local">Interfaces Internes accès Local (<code>internInterfaceHaveAccessAsLocal</code>)</label>
            <textarea id="cfg-inter-intern-local" class="input-field font-mono" rows="2"></textarea>
          </div>
          <div class="form-group">
            <label for="cfg-inter-local">Interfaces Locales (<code>interfaceLocal</code>)</label>
            <textarea id="cfg-inter-local" class="input-field font-mono" rows="2"></textarea>
          </div>
          <div class="form-group">
            <label for="cfg-inter-dhcp">Interfaces avec DHCP actif (<code>interfaceWithDHCP</code>: <code>iface;v4;v6</code>)</label>
            <textarea id="cfg-inter-dhcp" class="input-field font-mono" rows="2"></textarea>
          </div>
          <div class="form-group">
            <label for="cfg-inter-norules">Interfaces sans règles auto (<code>interfaceWithNoRules</code>)</label>
            <textarea id="cfg-inter-norules" class="input-field font-mono" rows="2"></textarea>
          </div>
          <div class="form-group">
            <label for="cfg-ip-autor">IPs de Confiance (<code>IPAutor</code> — IPv4 / IPv6 / CIDR)</label>
            <textarea id="cfg-ip-autor" class="input-field font-mono" rows="2"></textarea>
          </div>
          <div class="form-group">
            <label for="cfg-ip-autor-dnat-tcp">DNAT TCP IPs de Confiance (<code>IPAutorDnatPortTCP</code>)</label>
            <textarea id="cfg-ip-autor-dnat-tcp" class="input-field font-mono" rows="2"></textarea>
          </div>
          <div class="form-group">
            <label for="cfg-ip-autor-dnat-udp">DNAT UDP IPs de Confiance (<code>IPAutorDnatPortUDP</code>)</label>
            <textarea id="cfg-ip-autor-dnat-udp" class="input-field font-mono" rows="2"></textarea>
          </div>
        </div>
      </form>
    </section>

    <section class="card mt-5">
      <div class="list-header">
        <h2>Règles d'Ouverture par Zone (<code>ip_autor</code>, <code>internal</code>, <code>local</code>, <code>open</code>, <code>ww</code>)</h2>
        <div class="toolbar-group">
          <input type="text" id="zone-search-input" class="input-field search-input" placeholder="Filtrer port, conteneur, note..." aria-label="Filtrer les règles de zone">
          <select id="zone-filter-select" class="input-field select-compact" aria-label="Filtrer par zone">
            <option value="">Toutes les zones (0)</option>
            <option value="ip_autor">ip_autor (Trusted IPs)</option>
            <option value="internal">internal</option>
            <option value="local">local</option>
            <option value="open">open (GeoIP)</option>
            <option value="ww">ww (WorldWide)</option>
          </select>
          ${canEdit ? `<button type="button" id="btn-new-zone-rule" class="btn btn-primary">+ Nouvelle Règle de Zone</button>` : ""}
        </div>
      </div>
      <p class="text-muted text-sm mb-4">
        Vous pouvez enregistrer des règles pour n'importe quel conteneur Docker, même arrêté. Lors de la génération de <code>firewall.settings</code>, seules les règles dont le conteneur cible est <strong>RUNNING</strong> seront écrites dans le fichier généré.
      </p>
      <div class="table-container">
        <table class="data-table">
          <thead>
            <tr>
              <th>Zone</th>
              <th>Type (Variable)</th>
              <th>Valeur / Cible</th>
              <th>Conteneur Docker</th>
              <th>État Conteneur</th>
              <th>Activé</th>
              <th>Note</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody id="zone-rules-tbody"></tbody>
        </table>
      </div>
    </section>
  `);

  if (rebuilt) {
    setVal("zone-search-input", window._zoneSearchQuery || "");
    setVal("zone-filter-select", zoneFilterState);
  }
  updateDockerDatalists("dl-containers", "dl-networks", docker);
  setVal("cfg-main-inter", settings.main_inter);
  setVal("cfg-country-open", settings.country_open_port);
  setVal("cfg-blocked-country", settings.blocked_country);
  setVal("cfg-blocked-country-2", settings.blocked_country_2);
  setVal("cfg-inter-out", arrayToLines(settings.inter_out));
  setVal("cfg-inter-outside", arrayToLines(settings.interface_to_go_outside));
  setVal("cfg-inter-intern-local", arrayToLines(settings.intern_interface_have_access_as_local));
  setVal("cfg-inter-local", arrayToLines(settings.interface_local));
  setVal("cfg-inter-dhcp", dhcpLines);
  setVal("cfg-inter-norules", arrayToLines(settings.interface_with_no_rules));
  setVal("cfg-ip-autor", arrayToLines(settings.ip_autor));
  setVal("cfg-ip-autor-dnat-tcp", arrayToLines(settings.ip_autor_dnat_port_tcp));
  setVal("cfg-ip-autor-dnat-udp", arrayToLines(settings.ip_autor_dnat_port_udp));
  renderZoneRulesTbody();
}

function renderZoneRuleRow(r, canEdit) {
  return `<tr>
    <td class="font-mono"><span class="badge">${escapeHtml(r.zone)}</span></td>
    <td class="font-mono">${escapeHtml(r.rule_kind)}</td>
    <td class="font-mono">${escapeHtml(r.value)}</td>
    <td class="font-mono">${escapeHtml(r.container_name || "—")}</td>
    <td>${r.container_name ? statusBadge(r.container_status) : `<span class="text-muted text-sm">Hôte</span>`}</td>
    <td>${renderToggleBadge(r.enabled, canEdit, "data-toggle-zone", r.id)}</td>
    <td class="text-muted text-sm">${escapeHtml(r.comment || "—")}</td>
    <td class="row-actions">
      ${canEdit ? `<div class="row-actions-group">
        <button type="button" class="btn btn-secondary btn-sm" data-edit-zone="${escapeHtml(r.id)}">Éditer</button>
        <button type="button" class="btn btn-danger btn-sm" data-delete-zone="${escapeHtml(r.id)}">Suppr.</button>
      </div>` : "—"}
    </td>
  </tr>`;
}

function openEditorModal(modal, title, content, cancelId) {
  const previousFocus = document.activeElement;
  const slot = modal.querySelector(".modal-editor");
  const closeButton = modal.querySelector(".btn-modal-close");
  if (title !== null && title !== undefined) {
    const heading = modal.querySelector("h3");
    if (heading) heading.textContent = title;
  }
  if (slot && content !== null && content !== undefined) {
    slot.innerHTML = content;
  }
  const cancelButton = cancelId ? document.getElementById(cancelId) : null;

  const close = () => {
    if (modal._activeClose !== close) return;
    modal._activeClose = null;
    modal.classList.add("hidden");
    modal.onclick = null;
    modal.onkeydown = null;
    if (closeButton) closeButton.onclick = null;
    if (cancelButton) cancelButton.onclick = null;
    if (slot) slot.replaceChildren();
    if (previousFocus?.isConnected) previousFocus.focus();
  };
  modal._activeClose = close;
  if (closeButton) closeButton.onclick = close;
  if (cancelButton) cancelButton.onclick = close;
  modal.onclick = (event) => {
    if (event.target === modal) close();
  };
  modal.onkeydown = (event) => {
    if (event.key === "Escape") close();
  };
  modal.classList.remove("hidden");
  (closeButton || cancelButton)?.focus();
  return close;
}

function parseZoneRuleToFormState(existing) {
  const kind = existing?.rule_kind || "DockerTCP";
  const value = existing?.value || "";
  const proto = kind.endsWith("UDP") ? "UDP" : "TCP";
  const parts = value.split(",").map((s) => s.trim());
  const state = {
    zone: existing?.zone || "open",
    mode: "docker",
    proto,
    kind,
    hostPort: "",
    hostRedirectPort: "",
    dnatPortIn: "",
    dnatIface: "",
    dnatIpv4: "",
    dnatIpv6: "",
    dnatPortTarget: "",
    dockerExtPort: "",
    dockerNet: "",
    dockerContainer: "",
    dockerPort: "",
  };
  if (kind.startsWith("OpenPorts")) {
    state.mode = "host";
    state.hostPort = value;
  } else if (kind.startsWith("RedirectPort")) {
    state.mode = "host";
    state.hostPort = parts[0] || "";
    state.hostRedirectPort = parts[1] || "";
  } else if (kind.startsWith("DnatPort")) {
    state.mode = "dnat";
    state.dnatPortIn = parts[0] || "";
    state.dnatIface = parts[1] || "";
    state.dnatIpv4 = parts[2] || "";
    state.dnatIpv6 = parts[3] || "";
    state.dnatPortTarget = parts[4] || "";
  } else {
    state.mode = "docker";
    state.dockerExtPort = parts[0] || "";
    state.dockerNet = parts[1] || "";
    state.dockerContainer = parts[2] || "";
    state.dockerPort = parts[3] || "";
  }
  return state;
}

function showZoneRuleForm(existing) {
  const modal = document.getElementById("zone-rule-modal");
  const initial = parseZoneRuleToFormState(existing);
  const close = openEditorModal(modal, existing ? "Modifier la Règle Firewall" : "Nouvelle Règle Firewall", `
    <form id="zone-rule-editor-form">
      <div class="grid-2 mt-2">
        <div class="form-group">
          <label for="zr-zone">Zone réseau</label>
          <select id="zr-zone" class="input-field" required>
            ${[
              ["open", "open — Externe (filtré GeoIP countryOpenPort)"],
              ["ww", "ww — WorldWide (toutes origines)"],
              ["local", "local — Interfaces locales"],
              ["internal", "internal — Interfaces internes / VPN"],
              ["ip_autor", "ip_autor — IPs de confiance (DNAT & Docker)"],
            ]
              .map(([z, label]) => `<option value="${z}" ${initial.zone === z ? "selected" : ""}>${label}</option>`)
              .join("")}
          </select>
        </div>
        <div class="form-group">
          <label for="zr-proto">Protocole</label>
          <select id="zr-proto" class="input-field">
            <option value="TCP" ${initial.proto === "TCP" ? "selected" : ""}>TCP</option>
            <option value="UDP" ${initial.proto === "UDP" ? "selected" : ""}>UDP</option>
          </select>
        </div>
      </div>

      <div class="form-group mt-2">
        <label>Que souhaitez-vous faire ?</label>
        <div class="rule-mode-selector" role="group" aria-label="Type de règle firewall">
          <button type="button" class="rule-mode-btn" data-zr-mode="host">
            <span class="rule-mode-title">Port sur l'host</span>
            <span class="rule-mode-desc">Ouvrir un port entrant sur ce serveur (ou redirection locale)</span>
          </button>
          <button type="button" class="rule-mode-btn" data-zr-mode="dnat">
            <span class="rule-mode-title">NAT vers un autre host</span>
            <span class="rule-mode-desc">Rediriger un port vers une IP externe/LAN/VM (DNAT)</span>
          </button>
          <button type="button" class="rule-mode-btn" data-zr-mode="docker">
            <span class="rule-mode-title">NAT vers un conteneur Docker</span>
            <span class="rule-mode-desc">Par nom + réseau + ports (sans IP, validé via Docker)</span>
          </button>
        </div>
        <small id="zr-mode-hint" class="field-hint"></small>
      </div>

      <div id="zr-host-panel" class="rule-mode-panel">
        <div class="rule-mode-grid rule-mode-grid-host">
          <div class="form-group">
            <label for="zr-host-port">Port (ou plage) sur l'host</label>
            <input type="text" id="zr-host-port" class="input-field font-mono" value="${escapeHtml(initial.hostPort)}" placeholder="Ex: 443 ou 8000:8010">
          </div>
          <div class="form-group">
            <label for="zr-host-redirect-port">Port cible local (optionnel)</label>
            <input type="text" id="zr-host-redirect-port" class="input-field font-mono" value="${escapeHtml(initial.hostRedirectPort)}" placeholder="Vide = ouverture directe">
          </div>
        </div>
        <small class="field-hint">Si le port cible est renseigné et différent du port entrant, génère <code>RedirectPortTCP/UDP</code> ; sinon <code>OpenPortsTCP/UDP</code>.</small>
      </div>

      <div id="zr-dnat-panel" class="rule-mode-panel">
        <div class="rule-mode-grid rule-mode-grid-dnat">
          <div class="form-group">
            <label for="zr-dnat-port-in">Port entrant</label>
            <input type="text" id="zr-dnat-port-in" class="input-field font-mono" value="${escapeHtml(initial.dnatPortIn)}" placeholder="Ex: 47989">
          </div>
          <div class="form-group">
            <label for="zr-dnat-iface">Interface de sortie</label>
            <input type="text" id="zr-dnat-iface" class="input-field font-mono" value="${escapeHtml(initial.dnatIface)}" placeholder="Ex: virbr1 ou lan0">
          </div>
          <div class="form-group">
            <label for="zr-dnat-port-target">Port cible</label>
            <input type="text" id="zr-dnat-port-target" class="input-field font-mono" value="${escapeHtml(initial.dnatPortTarget)}" placeholder="Ex: 47989">
          </div>
          <div class="form-group">
            <label for="zr-dnat-ipv4">IPv4 cible</label>
            <input type="text" id="zr-dnat-ipv4" class="input-field font-mono" value="${escapeHtml(initial.dnatIpv4)}" placeholder="Ex: 192.0.2.10">
          </div>
          <div class="form-group">
            <label for="zr-dnat-ipv6">IPv6 cible (optionnelle)</label>
            <input type="text" id="zr-dnat-ipv6" class="input-field font-mono" value="${escapeHtml(initial.dnatIpv6)}" placeholder="Ex: 2001:db8::10">
          </div>
        </div>
        <small class="field-hint">Format <code>portIN,interOUT,IPv4,IPv6,portTarget</code>. Note : <code>scripts_etc/firewall</code> applique la règle DNAT IPv4 sans condition sur le champ IPv4 — renseignez une IPv4 cible.</small>
      </div>

      <div id="zr-docker-panel" class="rule-mode-panel">
        <div class="rule-mode-grid rule-mode-grid-docker">
          <div class="form-group">
            <label for="zr-helper-extport">Port externe</label>
            <input type="text" id="zr-helper-extport" class="input-field font-mono" value="${escapeHtml(initial.dockerExtPort)}" placeholder="Ex: 443" aria-label="Port externe">
          </div>
          <div class="form-group">
            <label for="zr-helper-net">Réseau Docker</label>
            <input type="text" id="zr-helper-net" list="dl-networks" class="input-field font-mono" value="${escapeHtml(initial.dockerNet)}" placeholder="Ex: ext ou isolate" aria-label="Réseau Docker">
          </div>
          <div class="form-group">
            <label for="zr-helper-container">Conteneur Docker (nom)</label>
            <input type="text" id="zr-helper-container" list="dl-containers" class="input-field font-mono" value="${escapeHtml(initial.dockerContainer)}" placeholder="Ex: traefik" aria-label="Nom du conteneur">
          </div>
          <div class="form-group">
            <label for="zr-helper-cport">Port du conteneur</label>
            <input type="text" id="zr-helper-cport" class="input-field font-mono" value="${escapeHtml(initial.dockerPort)}" placeholder="Ex: 443" aria-label="Port cible">
          </div>
        </div>
        <small class="field-hint">Aucune IP de conteneur n'est stockée : seuls le nom, le réseau et les ports sont générés. La découverte Docker (<code>tcp://dockersocprox:2375</code>) sert à l'autocomplétion et à valider la présence du conteneur lors de la génération.</small>
      </div>

      <div class="rule-syntax-preview">
        <div class="rule-syntax-meta">
          <label for="zr-value">Aperçu syntaxe <code>firewall.settings</code></label>
          <select id="zr-kind" class="input-field font-mono input-order-wide" aria-label="Type de règle" required>
            ${[
              "DockerTCP",
              "DockerUDP",
              "OpenPortsTCP",
              "OpenPortsUDP",
              "RedirectPortTCP",
              "RedirectPortUDP",
              "DnatPortTCP",
              "DnatPortUDP",
            ]
              .map((k) => `<option value="${k}" ${initial.kind === k ? "selected" : ""}>${k}</option>`)
              .join("")}
          </select>
        </div>
        <input type="text" id="zr-value" class="input-field font-mono" value="${escapeHtml(existing ? existing.value : "")}" placeholder="Ex: 443 ou 443,ext,traefik,443" required>
      </div>

      <div class="grid-2 mt-2">
        <div class="form-group">
          <label for="zr-comment">Commentaire (optionnel)</label>
          <input type="text" id="zr-comment" class="input-field" value="${escapeHtml(existing?.comment || "")}">
        </div>
        <div class="form-group form-inline-row form-inline-end">
          <label class="checkbox-container"><input type="checkbox" id="zr-enabled" ${!existing || existing.enabled ? "checked" : ""}> <span>Règle activée</span></label>
          <label for="zr-order">Ordre:</label>
          <input type="number" id="zr-order" class="input-field font-mono input-order" value="${existing ? existing.sort_order : 100}">
        </div>
      </div>
      <div class="form-actions mt-3">
        <button type="submit" class="btn btn-primary">${existing ? "Mettre à jour" : "Créer la règle"}</button>
        <button type="button" id="zr-cancel" class="btn btn-cancel">Annuler</button>
      </div>
    </form>
  `, "zr-cancel");

  let activeMode = initial.mode;
  const zoneEl = document.getElementById("zr-zone");
  const protoEl = document.getElementById("zr-proto");
  const kindEl = document.getElementById("zr-kind");
  const valueEl = document.getElementById("zr-value");
  const hintEl = document.getElementById("zr-mode-hint");
  const hostPanel = document.getElementById("zr-host-panel");
  const dnatPanel = document.getElementById("zr-dnat-panel");
  const dockerPanel = document.getElementById("zr-docker-panel");
  const modeButtons = Array.from(modal.querySelectorAll("[data-zr-mode]"));

  const syncModeUi = (shouldRebuildValue) => {
    const isIpAutor = zoneEl.value === "ip_autor";
    if (isIpAutor && activeMode === "host") {
      activeMode = "dnat";
    }
    modeButtons.forEach((btn) => {
      const m = btn.dataset.zrMode;
      const disabled = isIpAutor && m === "host";
      btn.disabled = disabled;
      btn.classList.toggle("active", m === activeMode);
      btn.setAttribute("aria-pressed", String(m === activeMode));
    });
    hintEl.textContent = isIpAutor
      ? "Zone ip_autor : scripts_etc/firewall expose uniquement IPAutorDnatPort* et IPAutorDocker* (les ports host sont déjà autorisés pour IPAutor)."
      : "";
    hostPanel.classList.toggle("hidden", activeMode !== "host");
    dnatPanel.classList.toggle("hidden", activeMode !== "dnat");
    dockerPanel.classList.toggle("hidden", activeMode !== "docker");

    const proto = protoEl.value === "UDP" ? "UDP" : "TCP";
    if (activeMode === "host") {
      const port = document.getElementById("zr-host-port").value.trim();
      const target = document.getElementById("zr-host-redirect-port").value.trim();
      const isRedirect = Boolean(target && target !== port);
      kindEl.value = `${isRedirect ? "RedirectPort" : "OpenPorts"}${proto}`;
      if (shouldRebuildValue && port) {
        valueEl.value = isRedirect ? `${port},${target}` : port;
      }
    } else if (activeMode === "dnat") {
      kindEl.value = `DnatPort${proto}`;
      if (shouldRebuildValue) {
        const pIn = document.getElementById("zr-dnat-port-in").value.trim();
        const iface = document.getElementById("zr-dnat-iface").value.trim();
        const ip4 = document.getElementById("zr-dnat-ipv4").value.trim();
        const ip6 = document.getElementById("zr-dnat-ipv6").value.trim();
        const pOut = document.getElementById("zr-dnat-port-target").value.trim();
        if (pIn || iface || ip4 || ip6 || pOut) {
          valueEl.value = `${pIn},${iface},${ip4},${ip6},${pOut}`;
        }
      }
    } else {
      kindEl.value = `Docker${proto}`;
      if (shouldRebuildValue) {
        const ep = document.getElementById("zr-helper-extport").value.trim();
        const net = document.getElementById("zr-helper-net").value.trim();
        const c = document.getElementById("zr-helper-container").value.trim();
        const cp = document.getElementById("zr-helper-cport").value.trim();
        if (ep || net || c || cp) {
          valueEl.value = `${ep},${net},${c},${cp}`;
        }
      }
    }
  };

  modeButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      if (btn.disabled) return;
      activeMode = btn.dataset.zrMode;
      syncModeUi(true);
    });
  });

  zoneEl.addEventListener("change", () => syncModeUi(false));
  protoEl.addEventListener("change", () => syncModeUi(false));
  kindEl.addEventListener("change", () => {
    const k = kindEl.value;
    protoEl.value = k.endsWith("UDP") ? "UDP" : "TCP";
    if (k.startsWith("OpenPorts") || k.startsWith("RedirectPort")) {
      activeMode = "host";
    } else if (k.startsWith("DnatPort")) {
      activeMode = "dnat";
    } else {
      activeMode = "docker";
    }
    syncModeUi(false);
  });

  [
    "zr-host-port",
    "zr-host-redirect-port",
    "zr-dnat-port-in",
    "zr-dnat-iface",
    "zr-dnat-ipv4",
    "zr-dnat-ipv6",
    "zr-dnat-port-target",
    "zr-helper-extport",
    "zr-helper-net",
    "zr-helper-container",
    "zr-helper-cport",
  ].forEach((id) => {
    document.getElementById(id).addEventListener("input", () => syncModeUi(true));
  });

  syncModeUi(false);

  bindEntityModalForm("zone-rule-editor-form", {
    endpoint: "/api/firewall/zones",
    existing,
    buildPayload: () => ({
      zone: zoneEl.value,
      rule_kind: kindEl.value,
      value: getTrimmed("zr-value"),
      enabled: document.getElementById("zr-enabled").checked,
      comment: getTrimmed("zr-comment") || null,
      sort_order: Number.isFinite(Number(document.getElementById("zr-order").value))
        ? Number(document.getElementById("zr-order").value)
        : 0,
    }),
    successMessage: "Règle de zone enregistrée",
    close,
    refresh: refreshZoneRules,
  });
}

/* ---------------------------------------------------------------------- *
 * Tab 2: Docker Discovery & Inter-Container Rules (dockerAccessBetweenThem)
 * ---------------------------------------------------------------------- */

function ensureDockerDelegation(panel) {
  bindPanelDelegation(panel, {
    onInput: (e) => {
      if (e.target.id === "docker-rule-search") {
        window._dockerSearchQuery = e.target.value;
        renderDockerRulesTbody();
      }
    },
    onSubmit: (e) => {
      if (e.target.id !== "docker-networks-settings-form") return;
      e.preventDefault();
      if (!(me?.is_master || me?.can_manage_settings)) return;
      submitAndRefresh({
        action: () => client.put("/api/firewall/settings", {
          docker_network_with_internet_access: linesToArray(document.getElementById("dk-net-internet").value),
          docker_network_with_access: linesToArray(document.getElementById("dk-net-access").value),
        }),
        successMessage: "Réseaux Docker sauvegardés",
        errorPrefix: "Erreur sauvegarde: ",
        refresh: renderDockerTab,
      });
    },
    onClick: (e) => {
      if (!(me?.is_master || me?.can_manage_settings)) return;
      if (e.target.closest("#btn-new-docker-rule")) {
        showDockerRuleForm(null);
        return;
      }
      const toggleBtn = e.target.closest("[data-toggle-dkrule]");
      if (toggleBtn) {
        const rule = cachedDockerRules.find((r) => r.id === toggleBtn.dataset.toggleDkrule);
        if (!rule) return;
        submitAndRefresh({
          action: () => client.put("/api/firewall/docker-rules/" + rule.id, {
            source_container: rule.source_container,
            destination_container: rule.destination_container,
            network_name: rule.network_name,
            proto: rule.proto,
            ports: rule.ports,
            enabled: !rule.enabled,
            comment: rule.comment || null,
            sort_order: rule.sort_order ?? 0,
          }),
          successMessage: rule.enabled ? "Flux désactivé" : "Flux activé",
          errorPrefix: "Erreur bascule: ",
          refresh: refreshDockerRules,
        });
        return;
      }
      const editBtn = e.target.closest("[data-edit-dkrule]");
      if (editBtn) {
        const rule = cachedDockerRules.find((r) => r.id === editBtn.dataset.editDkrule);
        if (rule) showDockerRuleForm(rule);
        return;
      }
      const delBtn = e.target.closest("[data-delete-dkrule]");
      if (delBtn && confirm("Supprimer ce flux inter-conteneurs ?")) {
        submitAndRefresh({
          action: () => client.del("/api/firewall/docker-rules/" + delBtn.dataset.deleteDkrule),
          successMessage: "Flux supprimé",
          errorPrefix: "Erreur suppression: ",
          refresh: refreshDockerRules,
        });
      }
    },
  });
}

function renderDockerRulesTbody() {
  const canEdit = me?.is_master || me?.can_manage_settings;
  const q = (window._dockerSearchQuery || "").toLowerCase();
  const visibleRules = q
    ? cachedDockerRules.filter((r) => `${r.source_container} ${r.destination_container} ${r.network_name} ${r.proto} ${r.ports} ${r.comment || ""}`.toLowerCase().includes(q))
    : cachedDockerRules;
  const tbody = document.getElementById("docker-rules-tbody");
  if (!tbody) return;
  tbody.innerHTML = visibleRules.length ? visibleRules.map((r) => `
    <tr>
      <td class="font-mono">${escapeHtml(r.source_container)}</td>
      <td>${statusBadge(r.source_status)}</td>
      <td class="font-mono">${escapeHtml(r.destination_container)}</td>
      <td>${statusBadge(r.destination_status)}</td>
      <td class="font-mono">${escapeHtml(r.network_name)}</td>
      <td class="font-mono">${escapeHtml(r.proto.toUpperCase())}</td>
      <td class="font-mono">${escapeHtml(r.ports)}</td>
      <td>${renderToggleBadge(r.enabled, canEdit, "data-toggle-dkrule", r.id)}</td>
      <td class="row-actions">
        ${canEdit ? `<div class="row-actions-group">
          <button type="button" class="btn btn-secondary btn-sm" data-edit-dkrule="${escapeHtml(r.id)}">Éditer</button>
          <button type="button" class="btn btn-danger btn-sm" data-delete-dkrule="${escapeHtml(r.id)}">Suppr.</button>
        </div>` : "—"}
      </td>
    </tr>`).join("") : `<tr><td colspan="9" class="empty-state">Aucun flux inter-conteneurs pour ce filtre.</td></tr>`;
}

async function refreshDockerRules() {
  cachedDockerRules = await client.get("/api/firewall/docker-rules");
  renderDockerRulesTbody();
}

async function renderDockerTab() {
  const panel = document.getElementById("tab-docker");
  if (!panel) return;
  if (!canAccessTab(me, "docker")) {
    panel.innerHTML = '<section class="card"><p class="empty-state">Missing <code>can_manage_settings</code> permission.</p></section>';
    delete panel.dataset.permKey;
    return;
  }
  ensureDockerDelegation(panel);
  const [settings, docker, interRules] = await Promise.all([
    client.get("/api/firewall/settings"),
    client.get("/api/docker/discovery"),
    client.get("/api/firewall/docker-rules"),
  ]);
  cachedSettings = settings;
  cachedDockerDiscovery = docker;
  cachedDockerRules = interRules;

  const canEdit = Boolean(me?.is_master || me?.can_manage_settings);
  const rebuilt = ensurePanelShell(panel, String(canEdit), () => `
    <datalist id="dl-docker-containers"></datalist>
    <datalist id="dl-docker-networks"></datalist>

    <section class="card">
      <form id="docker-networks-settings-form">
        <div class="list-header">
          <div>
            <h2>Réseaux Docker &amp; Accès Internet (<code>firewall.settings</code>)</h2>
            <p class="subtitle">Déclarez les réseaux autorisés à sortir sur Internet ou gérés par le pare-feu.</p>
          </div>
          ${canEdit ? `<button type="submit" class="btn btn-primary">Sauvegarder les Réseaux Docker</button>` : ""}
        </div>
        <div class="grid-2">
          <div class="form-group">
            <label for="dk-net-internet">Réseaux Docker avec accès Internet sortant (<code>dockerNetworkWithInternetAccess</code> — 1 par ligne)</label>
            <textarea id="dk-net-internet" class="input-field font-mono" rows="3"></textarea>
          </div>
          <div class="form-group">
            <label for="dk-net-access">Réseaux Docker gérés par le pare-feu (<code>dockerNetworkWithAccess</code> — 1 par ligne)</label>
            <textarea id="dk-net-access" class="input-field font-mono" rows="3"></textarea>
          </div>
        </div>
      </form>
    </section>

    <section class="card mt-5">
      <div class="list-header">
        <h2>Flux Inter-Conteneurs (<code>dockerAccessBetweenThem</code>)</h2>
        <div class="toolbar-group">
          <input type="text" id="docker-rule-search" class="input-field search-input" placeholder="Filtrer conteneur, port, réseau..." aria-label="Filtrer les flux inter-conteneurs">
          ${canEdit ? `<button type="button" id="btn-new-docker-rule" class="btn btn-primary">+ Nouveau Flux Inter-Conteneurs</button>` : ""}
        </div>
      </div>
      <p class="text-muted text-sm mb-4">
        Format généré: <code>source;destination;network;proto;ports</code>. Lors du clic sur <strong>Générer</strong>, seules les règles dont les <strong>deux conteneurs (source ET destination) sont RUNNING</strong> sont écrites dans <code>firewall.settings</code>.
      </p>
      <div class="table-container">
        <table class="data-table">
          <thead>
            <tr>
              <th>Conteneur Source</th>
              <th>État Source</th>
              <th>Conteneur Destination</th>
              <th>État Destination</th>
              <th>Réseau Docker</th>
              <th>Proto</th>
              <th>Ports</th>
              <th>Activé</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody id="docker-rules-tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="card mt-6">
      <div class="list-header">
        <h2>Inventaire du Démon Docker (<code id="docker-daemon-endpoint"></code>)</h2>
        <span id="docker-daemon-status"></span>
      </div>
      <div class="grid-2">
        <div class="table-container">
          <h3>Conteneurs Découverts</h3>
          <table class="data-table">
            <thead><tr><th>Nom</th><th>État</th><th>Image</th><th>Réseaux &amp; IPs</th></tr></thead>
            <tbody id="docker-containers-tbody"></tbody>
          </table>
        </div>
        <div class="table-container">
          <h3>Réseaux Docker Découverts</h3>
          <table class="data-table">
            <thead><tr><th>Nom</th><th>Driver</th><th>Subnets</th></tr></thead>
            <tbody id="docker-networks-tbody"></tbody>
          </table>
        </div>
      </div>
    </section>
  `);

  if (rebuilt) setVal("docker-rule-search", window._dockerSearchQuery || "");
  updateDockerDatalists("dl-docker-containers", "dl-docker-networks", docker);
  setVal("dk-net-internet", arrayToLines(settings.docker_network_with_internet_access));
  setVal("dk-net-access", arrayToLines(settings.docker_network_with_access));
  renderDockerRulesTbody();

  const epEl = document.getElementById("docker-daemon-endpoint");
  if (epEl) epEl.textContent = docker.endpoint || "";
  const stEl = document.getElementById("docker-daemon-status");
  if (stEl) {
    stEl.innerHTML = docker.reachable
      ? `<span class="badge badge-running">CONNECTÉ (${docker.containers.length} conteneurs, ${docker.networks.length} réseaux)</span>`
      : `<span class="badge badge-missing">INJOIGNABLE: ${escapeHtml(docker.error || "")}</span>`;
  }
  const cBody = document.getElementById("docker-containers-tbody");
  if (cBody) {
    cBody.innerHTML = docker.containers.length ? docker.containers.map((c) => {
      const nets = Object.entries(c.networks || {})
        .map(([n, ip]) => `${n}: ${ip.ipv4 || "—"} ${ip.ipv6 ? "/ " + ip.ipv6 : ""}`)
        .join(" | ");
      return `<tr>
        <td class="font-mono">${escapeHtml(c.name)}</td>
        <td>${statusBadge(c.state)}</td>
        <td class="font-mono text-sm">${escapeHtml(c.image)}</td>
        <td class="font-mono text-sm">${escapeHtml(nets || "—")}</td>
      </tr>`;
    }).join("") : `<tr><td colspan="4" class="empty-state">Aucun conteneur retourné par le démon Docker.</td></tr>`;
  }
  const nBody = document.getElementById("docker-networks-tbody");
  if (nBody) {
    nBody.innerHTML = docker.networks.length ? docker.networks.map((n) => `<tr>
      <td class="font-mono">${escapeHtml(n.name)}</td>
      <td class="font-mono">${escapeHtml(n.driver)}</td>
      <td class="font-mono text-sm">${escapeHtml((n.subnets || []).join(", ") || "—")}</td>
    </tr>`).join("") : `<tr><td colspan="3" class="empty-state">Aucun réseau retourné par le démon Docker.</td></tr>`;
  }
}

function showDockerRuleForm(existing) {
  const modal = document.getElementById("docker-rule-modal");
  const close = openEditorModal(modal, existing ? "Modifier le Flux Inter-Conteneurs" : "Nouveau Flux Inter-Conteneurs", `
    <form id="docker-rule-editor-form">
      <div class="grid-2 mt-3">
        <div class="form-group">
          <label for="dkr-src">Conteneur Source (champ libre ou sélection)</label>
          <input type="text" id="dkr-src" list="dl-docker-containers" class="input-field font-mono" value="${escapeHtml(existing?.source_container || "")}" placeholder="ex: traefik" required>
        </div>
        <div class="form-group">
          <label for="dkr-dst">Conteneur Destination (champ libre ou sélection)</label>
          <input type="text" id="dkr-dst" list="dl-docker-containers" class="input-field font-mono" value="${escapeHtml(existing?.destination_container || "")}" placeholder="ex: jellyfin_theatre" required>
        </div>
        <div class="form-group">
          <label for="dkr-net">Réseau Docker</label>
          <input type="text" id="dkr-net" list="dl-docker-networks" class="input-field font-mono" value="${escapeHtml(existing?.network_name || "")}" placeholder="ex: isolate ou ext" required>
        </div>
        <div class="form-group">
          <label for="dkr-proto">Protocole &amp; Ports (séparés par <code>;</code> si multiples)</label>
          <div class="inline-pair">
            <select id="dkr-proto" class="input-field font-mono select-proto">
              <option value="tcp" ${!existing || existing.proto === "tcp" ? "selected" : ""}>tcp</option>
              <option value="udp" ${existing?.proto === "udp" ? "selected" : ""}>udp</option>
            </select>
            <input type="text" id="dkr-ports" class="input-field font-mono" value="${escapeHtml(existing?.ports || "")}" placeholder="ex: 8096 ou 80;443" aria-label="Ports" required>
          </div>
        </div>
        <div class="form-group">
          <label for="dkr-comment">Commentaire</label>
          <input type="text" id="dkr-comment" class="input-field" value="${escapeHtml(existing?.comment || "")}">
        </div>
        <div class="form-group form-inline-row form-inline-end">
          <label class="checkbox-container"><input type="checkbox" id="dkr-enabled" ${!existing || existing.enabled ? "checked" : ""}> <span>Règle activée</span></label>
          <label for="dkr-order">Ordre:</label>
          <input type="number" id="dkr-order" class="input-field font-mono input-order" value="${existing ? existing.sort_order : 100}">
        </div>
      </div>
      <div class="form-actions mt-3">
        <button type="submit" class="btn btn-primary">${existing ? "Mettre à jour" : "Créer"}</button>
        <button type="button" id="dkr-cancel" class="btn btn-cancel">Annuler</button>
      </div>
    </form>
  `, "dkr-cancel");

  bindEntityModalForm("docker-rule-editor-form", {
    endpoint: "/api/firewall/docker-rules",
    existing,
    buildPayload: () => ({
      source_container: getTrimmed("dkr-src"),
      destination_container: getTrimmed("dkr-dst"),
      network_name: getTrimmed("dkr-net"),
      proto: document.getElementById("dkr-proto").value,
      ports: getTrimmed("dkr-ports"),
      enabled: document.getElementById("dkr-enabled").checked,
      comment: getTrimmed("dkr-comment") || null,
      sort_order: Number(document.getElementById("dkr-order").value) || 0,
    }),
    successMessage: "Flux inter-conteneurs enregistré",
    close,
    refresh: refreshDockerRules,
  });
}

/* ---------------------------------------------------------------------- *
 * Tab 3: Special Rules Editor & 3-Stage Validator (firewall.rules.special)
 * ---------------------------------------------------------------------- */

function ensureSpecialRulesDelegation(panel) {
  bindPanelDelegation(panel, {
    onKeydown: (e) => {
      if (e.target.id === "special-rules-textarea" && e.key === "Tab") {
        e.preventDefault();
        const textarea = e.target;
        const start = textarea.selectionStart;
        const end = textarea.selectionEnd;
        textarea.value = textarea.value.substring(0, start) + "\t" + textarea.value.substring(end);
        textarea.selectionStart = textarea.selectionEnd = start + 1;
      }
    },
    onClick: async (e) => {
      const textarea = document.getElementById("special-rules-textarea");
      const insertBtn = e.target.closest("[data-insert-fn]");
      if (insertBtn && textarea) {
        const fn = cachedSpecialRulesData?.tools_functions?.[Number(insertBtn.dataset.insertFn)];
        if (!fn) return;
        const start = textarea.selectionStart;
        const end = textarea.selectionEnd;
        textarea.value = textarea.value.substring(0, start) + fn.usage + "\n" + textarea.value.substring(end);
        textarea.focus();
        return;
      }
      if (e.target.closest("#btn-validate-special") && textarea) {
        try {
          const report = await client.post("/api/firewall/special-rules/validate", {
            script_content: textarea.value,
            allow_warnings: document.getElementById("special-allow-warnings")?.checked || false,
          });
          const slot = document.getElementById("special-validation-slot");
          if (slot) slot.innerHTML = renderValidationReportHtml(report);
          toast(report.valid ? "Validation 3 étapes réussie" : "Des problèmes ont été détectés", report.valid ? "success" : "error");
        } catch (err) {
          toast("Erreur validation: " + err.message, "error");
        }
        return;
      }
      if (e.target.closest("#btn-save-special") && textarea && (me?.is_master || me?.can_manage_special_rules)) {
        try {
          const res = await client.put("/api/firewall/special-rules", {
            script_content: textarea.value,
            allow_warnings: document.getElementById("special-allow-warnings")?.checked || false,
          });
          const slot = document.getElementById("special-validation-slot");
          if (slot) slot.innerHTML = renderValidationReportHtml(res.validation);
          const updatedAt = document.getElementById("special-updated-at");
          if (updatedAt && res.updated_at) updatedAt.textContent = `Dernière mise à jour : ${res.updated_at}`;
          toast("firewall.rules.special sauvegardé avec succès", "success");
        } catch (err) {
          if (err.validation) {
            const slot = document.getElementById("special-validation-slot");
            if (slot) slot.innerHTML = renderValidationReportHtml(err.validation);
          }
          toast("Sauvegarde refusée: " + err.message, "error");
        }
      }
    },
  });
}

async function renderSpecialRulesTab() {
  const panel = document.getElementById("tab-special-rules");
  if (!panel) return;
  if (!canAccessTab(me, "special-rules")) {
    panel.innerHTML = '<section class="card"><p class="empty-state">Missing <code>can_manage_special_rules</code> permission.</p></section>';
    delete panel.dataset.permKey;
    return;
  }
  ensureSpecialRulesDelegation(panel);
  const data = await client.get("/api/firewall/special-rules");
  cachedSpecialRulesData = data;
  const canEdit = Boolean(me?.is_master || me?.can_manage_special_rules);

  ensurePanelShell(panel, String(canEdit), () => `
    <section class="card">
      <div class="list-header">
        <h2>Éditeur Structuré <code>firewall.rules.special</code> &amp; Vérificateur d'Intégrité</h2>
        <div class="toolbar-group">
          <button type="button" id="btn-validate-special" class="btn btn-secondary">Vérifier l'Intégrité (3 étapes)</button>
          ${canEdit ? `<button type="button" id="btn-save-special" class="btn btn-primary">Sauvegarder .rules.special</button>` : ""}
        </div>
      </div>

      <div class="editor-layout">
        <div>
          <div class="code-editor-wrapper">
            <textarea id="special-rules-textarea" class="code-editor-textarea" spellcheck="false" aria-label="Éditeur de règles spéciales"></textarea>
          </div>
          <div class="special-editor-meta">
            <label class="checkbox-container text-sm">
              <input type="checkbox" id="special-allow-warnings">
              <span>Autoriser la sauvegarde malgré les avertissements <code>shellcheck</code> (si <code>bash -n</code> et variables OK)</span>
            </label>
            <span id="special-updated-at" class="text-sm text-muted"></span>
          </div>
          <div id="special-validation-slot"></div>
        </div>

        <aside class="card tools-sidebar">
          <h3>Fonctions <code>firewall.tools</code></h3>
          <p class="text-muted text-sm mb-3">
            Cliquez sur une fonction pour l'insérer dans l'éditeur à la position du curseur.
          </p>
          <div id="special-tools-list" class="tools-ref-list"></div>
          <details class="mt-4">
            <summary id="special-vars-summary" class="text-sm vars-summary"></summary>
            <div id="special-vars-list" class="font-mono text-sm vars-list"></div>
          </details>
        </aside>
      </div>
    </section>
  `);

  const textarea = document.getElementById("special-rules-textarea");
  if (textarea) {
    textarea.value = data.script_content || "";
    textarea.readOnly = !canEdit;
  }
  const updatedAt = document.getElementById("special-updated-at");
  if (updatedAt) updatedAt.textContent = `Dernière mise à jour : ${data.updated_at || ""}`;
  const slot = document.getElementById("special-validation-slot");
  if (slot) slot.innerHTML = renderValidationReportHtml(data.validation);
  const toolsList = document.getElementById("special-tools-list");
  if (toolsList) {
    toolsList.innerHTML = (data.tools_functions || []).map((fn, idx) => `
      <div class="tool-fn-card">
        <code>${escapeHtml(fn.usage)}</code>
        <p class="text-muted text-sm">${escapeHtml(fn.description)}</p>
        ${canEdit ? `<button type="button" class="btn btn-secondary btn-sm mt-2" data-insert-fn="${idx}">Insérer</button>` : ""}
      </div>
    `).join("");
  }
  const varsSummary = document.getElementById("special-vars-summary");
  if (varsSummary) varsSummary.textContent = `Constantes Système Connues (${(data.known_variables || []).length})`;
  const varsList = document.getElementById("special-vars-list");
  if (varsList) varsList.textContent = (data.known_variables || []).map((v) => `$${v}`).join(", ");
}

function renderValidationReportHtml(v) {
  if (!v) return "";
  const undefList = (v.undefined_variables || [])
    .map((u) => `<li>Ligne ${u.line} : <code>$${escapeHtml(u.variable)}</code> dans <code>${escapeHtml(u.context)}</code></li>`)
    .join("");
  const scList = (v.shellcheck_issues || [])
    .map((i) => `<li><code>${escapeHtml(i)}</code></li>`)
    .join("");

  return `
    <div class="validation-box ${v.valid ? "valid" : "invalid"}">
      <h3>Rapport d'Intégrité en 3 Étapes : ${v.valid ? `<span class="badge badge-running">VALIDE</span>` : `<span class="badge badge-missing">ERREURS DÉTECTÉES</span>`}</h3>
      <ul class="validation-list">
        <li><strong>Étape 1 (Syntaxe <code>bash -n</code>) :</strong> ${v.bash_n_ok ? `<span class="badge badge-running">OK</span>` : `<span class="badge badge-missing">ÉCHEC</span> <pre class="font-mono text-sm">${escapeHtml(v.bash_n_output)}</pre>`}</li>
        <li><strong>Étape 2 (Analyse statique <code>shellcheck</code>) :</strong> ${v.shellcheck_ok ? `<span class="badge badge-running">OK (${(v.shellcheck_issues || []).length} notes)</span>` : `<span class="badge badge-stopped">erreurs shellcheck</span>`}
          ${scList ? `<ul class="validation-sublist">${scList}</ul>` : ""}
        </li>
        <li><strong>Étape 3 (Résolution des variables <code>$CHAIN*</code> / <code>$IPS*</code> sur ${v.known_constants_count} constantes connues) :</strong> ${v.variables_ok ? `<span class="badge badge-running">OK (0 variable inconnue)</span>` : `<span class="badge badge-missing">${(v.undefined_variables || []).length} variable(s) non définie(s)</span>`}
          ${undefList ? `<ul class="validation-sublist">${undefList}</ul>` : ""}
        </li>
      </ul>
    </div>
  `;
}

/* ---------------------------------------------------------------------- *
 * Tab 4: Blocklists (firewall.get.list)
 * ---------------------------------------------------------------------- */

function ensureBlocklistsDelegation(panel) {
  bindPanelDelegation(panel, {
    onInput: (e) => {
      if (e.target.id === "blocklist-search") {
        window._blocklistSearchQuery = e.target.value;
        renderBlocklistsTbody();
      }
    },
    onClick: async (e) => {
      if (!(me?.is_master || me?.can_manage_blocklists)) return;
      if (e.target.closest("#btn-new-blocklist")) {
        showBlocklistForm(null);
        return;
      }
      const toggleBtn = e.target.closest("[data-toggle-bl]");
      if (toggleBtn) {
        const item = cachedBlocklistsData.items.find((x) => x.id === toggleBtn.dataset.toggleBl);
        if (!item) return;
        submitAndRefresh({
          action: () => client.put(`/api/firewall/blocklists/${item.id}`, {
            name: item.name,
            url: item.url,
            description: item.description || null,
            enabled: !item.enabled,
            sort_order: item.sort_order ?? 0,
          }),
          successMessage: item.enabled ? "Blocklist désactivée" : "Blocklist activée",
          errorPrefix: "Erreur bascule: ",
          refresh: renderBlocklistsTab,
        });
        return;
      }
      const testBtn = e.target.closest("[data-test-bl]");
      if (testBtn) {
        testBtn.disabled = true;
        testBtn.textContent = "Test...";
        try {
          const res = await client.post(`/api/firewall/blocklists/${testBtn.dataset.testBl}/test`);
          toast(`${res.name}: ${res.message}`, res.valid ? "success" : "error");
          await renderBlocklistsTab();
        } catch (err) {
          toast("Erreur test URL: " + err.message, "error");
          testBtn.disabled = false;
          testBtn.textContent = "Tester l'URL";
        }
        return;
      }
      const editBtn = e.target.closest("[data-edit-bl]");
      if (editBtn) {
        const item = cachedBlocklistsData.items.find((x) => x.id === editBtn.dataset.editBl);
        if (item) showBlocklistForm(item);
        return;
      }
      const delBtn = e.target.closest("[data-delete-bl]");
      if (delBtn && confirm("Supprimer cette liste de blocage ?")) {
        submitAndRefresh({
          action: () => client.del(`/api/firewall/blocklists/${delBtn.dataset.deleteBl}`),
          successMessage: "Blocklist supprimée",
          errorPrefix: "Erreur suppression: ",
          refresh: renderBlocklistsTab,
        });
      }
    },
  });
}

function renderBlocklistsTbody() {
  const canEdit = me?.is_master || me?.can_manage_blocklists;
  const q = (window._blocklistSearchQuery || "").toLowerCase();
  const visibleItems = q
    ? cachedBlocklistsData.items.filter((b) => `${b.name} ${b.url} ${b.description || ""}`.toLowerCase().includes(q))
    : cachedBlocklistsData.items;
  const tbody = document.getElementById("blocklists-tbody");
  if (!tbody) return;
  tbody.innerHTML = visibleItems.length ? visibleItems.map((b) => `
    <tr>
      <td class="font-mono">${escapeHtml(b.name)}</td>
      <td class="font-mono text-sm">${escapeHtml(b.url)}</td>
      <td>${renderToggleBadge(b.enabled, canEdit, "data-toggle-bl", b.id)}</td>
      <td>
        ${b.last_test_ok === true
          ? `<span class="badge badge-running">OK (${b.last_test_entries || 0} IPs)</span>`
          : b.last_test_ok === false
          ? `<span class="badge badge-missing">ÉCHEC</span>`
          : `<span class="text-muted text-sm">Non testé</span>`}
      </td>
      <td class="text-muted text-sm">${escapeHtml(b.description || "—")}</td>
      <td class="row-actions">
        ${canEdit ? `<div class="row-actions-group">
          <button type="button" class="btn btn-secondary btn-sm" data-test-bl="${escapeHtml(b.id)}">Tester l'URL</button>
          <button type="button" class="btn btn-secondary btn-sm" data-edit-bl="${escapeHtml(b.id)}">Éditer</button>
          <button type="button" class="btn btn-danger btn-sm" data-delete-bl="${escapeHtml(b.id)}">Suppr.</button>
        </div>` : "—"}
      </td>
    </tr>`).join("") : `<tr><td colspan="6" class="empty-state">Aucune blocklist pour ce filtre.</td></tr>`;
}

async function renderBlocklistsTab() {
  const panel = document.getElementById("tab-blocklists");
  if (!panel) return;
  if (!canAccessTab(me, "blocklists")) {
    panel.innerHTML = '<section class="card"><p class="empty-state">Missing <code>can_manage_blocklists</code> permission.</p></section>';
    delete panel.dataset.permKey;
    return;
  }
  ensureBlocklistsDelegation(panel);
  const data = await client.get("/api/firewall/blocklists");
  cachedBlocklistsData = data;
  const canEdit = Boolean(me?.is_master || me?.can_manage_blocklists);

  const rebuilt = ensurePanelShell(panel, String(canEdit), () => `
    <section class="card">
      <div class="list-header">
        <h2>Listes de Blocage IP (<code>firewall.get.list</code>)</h2>
        <div class="toolbar-group">
          <input type="text" id="blocklist-search" class="input-field search-input" placeholder="Filtrer nom, URL..." aria-label="Filtrer les listes de blocage">
          ${canEdit ? `<button type="button" id="btn-new-blocklist" class="btn btn-primary">+ Ajouter une Liste d'IPs</button>` : ""}
        </div>
      </div>
      <p class="text-muted text-sm mb-4">
        Chaque entrée active génère un appel <code>generate_list "&lt;URL&gt;" "&lt;nom&gt;" &amp;</code>. Les flux nécessitant une authentification JSON complexe (comme AbuseIPDB) sont ingérés par <code>simply_ip_sync</code> et exposés en liste brute sans authentification par <code>simply_ip_exporter</code>.
      </p>
      <div class="table-container">
        <table class="data-table">
          <thead>
            <tr>
              <th>Nom de Liste</th>
              <th>URL du Flux Brut (IPv4/IPv6/CIDR)</th>
              <th>Activé</th>
              <th>Dernier Test HTTP</th>
              <th>Description</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody id="blocklists-tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="card mt-6">
      <h2>Aperçu du Fichier <code>firewall.get.list</code> Généré</h2>
      <pre id="blocklists-preview" class="code-preview"></pre>
    </section>
  `);

  if (rebuilt) setVal("blocklist-search", window._blocklistSearchQuery || "");
  renderBlocklistsTbody();
  const preview = document.getElementById("blocklists-preview");
  if (preview) preview.textContent = data.script_preview || "";
}

function showBlocklistForm(existing) {
  const modal = document.getElementById("blocklist-modal");
  const close = openEditorModal(modal, existing ? "Modifier la Blocklist" : "Nouvelle Blocklist", `
    <form id="blocklist-editor-form">
      <div class="grid-2 mt-3">
        <div class="form-group">
          <label for="bl-name">Nom de Liste (2e argument de <code>generate_list</code>)</label>
          <input type="text" id="bl-name" class="input-field font-mono" value="${escapeHtml(existing?.name || "")}" placeholder="ex: abuseipdb_exporter ou drop_v4" required>
        </div>
        <div class="form-group">
          <label for="bl-url">URL du Flux Brut (HTTP/HTTPS sans auth)</label>
          <input type="url" id="bl-url" class="input-field font-mono" value="${escapeHtml(existing?.url || "")}" placeholder="https://..." required>
        </div>
        <div class="form-group">
          <label for="bl-desc">Description</label>
          <input type="text" id="bl-desc" class="input-field" value="${escapeHtml(existing?.description || "")}">
        </div>
        <div class="form-group form-inline-row form-inline-end">
          <label class="checkbox-container"><input type="checkbox" id="bl-enabled" ${!existing || existing.enabled ? "checked" : ""}> <span>Activer dans <code>firewall.get.list</code></span></label>
          <label for="bl-order">Ordre:</label>
          <input type="number" id="bl-order" class="input-field font-mono input-order" value="${existing ? existing.sort_order : 100}">
        </div>
      </div>
      <div class="form-actions mt-3">
        <button type="submit" class="btn btn-primary">${existing ? "Mettre à jour" : "Créer"}</button>
        <button type="button" id="bl-cancel" class="btn btn-cancel">Annuler</button>
      </div>
    </form>
  `, "bl-cancel");

  bindEntityModalForm("blocklist-editor-form", {
    endpoint: "/api/firewall/blocklists",
    existing,
    buildPayload: () => ({
      name: getTrimmed("bl-name"),
      url: getTrimmed("bl-url"),
      description: getTrimmed("bl-desc") || null,
      enabled: document.getElementById("bl-enabled").checked,
      sort_order: Number(document.getElementById("bl-order").value) || 0,
    }),
    successMessage: "Blocklist enregistrée",
    close,
    refresh: renderBlocklistsTab,
  });
}

/* ---------------------------------------------------------------------- *
 * Tab 5: Preview, Disk Generation & simply_hook_executor Integration
 * ---------------------------------------------------------------------- */

function ensureDeployDelegation(panel) {
  bindPanelDelegation(panel, {
    onSubmit: (e) => {
      if (e.target.id !== "deploy-config-form") return;
      e.preventDefault();
      if (!(me?.is_master || me?.can_manage_settings)) return;
      const payload = {
        output_dir: getTrimmed("dp-output-dir"),
        docker_endpoint: getTrimmed("dp-docker-endpoint"),
        tools_script_path: getTrimmed("dp-tools-path"),
        hook_executor_url: getTrimmed("dp-hook-url"),
        hook_reload_name: getTrimmed("dp-hook-reload"),
        hook_update_containers_name: getTrimmed("dp-hook-update"),
      };
      const keyVal = getTrimmed("dp-hook-key");
      if (keyVal) payload.hook_executor_api_key = keyVal;
      const secretVal = getTrimmed("dp-hook-secret");
      if (secretVal) payload.hook_executor_signing_secret = secretVal;
      submitAndRefresh({
        action: () => client.put("/api/firewall/settings", payload),
        successMessage: "Configuration déploiement & Hook Executor sauvegardée",
        errorPrefix: "Erreur sauvegarde: ",
        refresh: renderDeployTab,
      });
    },
    onClick: async (e) => {
      if (!(me?.is_master || me?.can_deploy_and_reload)) return;
      if (e.target.closest("#btn-generate-files")) {
        await submitAndRefresh({
          action: () => client.post("/api/firewall/generate"),
          errorPrefix: "Erreur génération: ",
          refresh: () => (activeTab === "deploy" ? renderDeployTab() : null),
          onSuccess: (res) => toast(
            `Fichiers générés dans ${res.bundle.output_dir} (${res.bundle.active_docker_inter_rules} flux Docker actifs, ${res.bundle.skipped_docker_inter_rules} inactifs ignorés)`,
            "success"
          ),
        });
        return;
      }
      if (e.target.closest("#btn-reload-fw")) {
        await submitAndRefresh({
          action: () => client.post("/api/firewall/reload"),
          errorPrefix: "Erreur reload firewall: ",
          onSuccess: (res) => toast(`Firewall rechargé via simply_hook_executor (${res.hook_name}, HTTP ${res.status_code})`, "success"),
        });
        return;
      }
      if (e.target.closest("#btn-generate-and-reload")) {
        await submitAndRefresh({
          action: () => client.post("/api/firewall/generate-and-reload"),
          errorPrefix: "Erreur Générer & Appliquer: ",
          refresh: () => (activeTab === "deploy" ? renderDeployTab() : null),
          onSuccess: notifyGenerateAndReload,
        });
        return;
      }
      if (e.target.closest("#btn-deploy-import")) {
        if (!confirm("Ré-importer les fichiers de référence depuis example/MainServ/etc_firewall ?")) return;
        await submitAndRefresh({
          action: () => client.post("/api/firewall/import", {}),
          errorPrefix: "Erreur import: ",
          refresh: renderDeployTab,
          onSuccess: (summary) => toast(
            `Import terminé: ${summary.zone_rules_imported} zones, ${summary.docker_inter_rules_imported} flux Docker, ${summary.blocklists_imported} blocklists`,
            "success"
          ),
        });
        return;
      }
      if (e.target.closest("#btn-deploy-update-containers")) {
        await submitAndRefresh({
          action: () => client.post("/api/firewall/update-containers"),
          errorPrefix: "Erreur hook mise à jour conteneurs: ",
          onSuccess: (res) => toast(`Hook '${res.hook_name}' exécuté (HTTP ${res.status_code})`, "success"),
        });
      }
    },
  });
}

async function renderDeployTab() {
  const panel = document.getElementById("tab-deploy");
  if (!panel) return;
  if (!canAccessTab(me, "deploy")) {
    panel.innerHTML = '<section class="card"><p class="empty-state">Missing <code>can_deploy_and_reload</code> or <code>can_manage_settings</code> permission.</p></section>';
    delete panel.dataset.permKey;
    return;
  }
  ensureDeployDelegation(panel);
  const canEditSettings = Boolean(me?.is_master || me?.can_manage_settings);
  const canDeploy = Boolean(me?.is_master || me?.can_deploy_and_reload);
  const [settings, preview] = await Promise.all([
    canEditSettings ? client.get("/api/firewall/settings").catch(() => ({})) : Promise.resolve({}),
    client.get("/api/firewall/preview"),
  ]);

  ensurePanelShell(panel, `${canEditSettings}:${canDeploy}`, () => `
    <section class="card">
      <div class="list-header">
        <h2>Actions de Déploiement &amp; Reload Firewall</h2>
        <div class="toolbar-group">
          ${canDeploy ? `
            <button id="btn-generate-files" type="button" class="btn btn-secondary btn-sm" title="Atomically write firewall.settings, firewall.rules.special and firewall.get.list to disk">Generate Files</button>
            <button id="btn-reload-fw" type="button" class="btn btn-secondary btn-sm" title="Trigger simply_hook_executor to reload the firewall">Reload Firewall</button>
            <button id="btn-generate-and-reload" type="button" class="btn btn-primary btn-sm" title="Generate all 3 files and immediately reload the firewall via simply_hook_executor">Generate &amp; Apply</button>
          ` : '<span class="text-muted text-sm">Privilèges insuffisants pour déployer ou recharger</span>'}
        </div>
      </div>
      <p class="subtitle">Générez les fichiers de configuration du pare-feu sur le disque ou déclenchez leur application à chaud via <code>simply_hook_executor</code>.</p>
    </section>

    ${canEditSettings ? `
    <section class="card">
      <div class="list-header">
        <h2>Configuration Déploiement, Démon Docker &amp; <code>simply_hook_executor</code></h2>
        <div class="toolbar-group">
          ${canDeploy ? `
            <button type="button" id="btn-deploy-import" class="btn btn-secondary btn-sm">Importer /example</button>
            <button type="button" id="btn-deploy-update-containers" class="btn btn-secondary btn-sm">Hook: Mettre à jour les Conteneurs</button>
          ` : ""}
        </div>
      </div>
      <form id="deploy-config-form">
        <div class="grid-2">
          <div class="form-group">
            <label for="dp-output-dir">Répertoire Cible sur Disque (<code>output_dir</code>)</label>
            <input type="text" id="dp-output-dir" class="input-field font-mono" required>
          </div>
          <div class="form-group">
            <label for="dp-docker-endpoint">Endpoint Démon Docker (<code>unix:///var/run/docker.sock</code> ou <code>http://...:2375</code>)</label>
            <input type="text" id="dp-docker-endpoint" class="input-field font-mono" required>
          </div>
          <div class="form-group">
            <label for="dp-tools-path">Chemin de référence <code>firewall.tools</code></label>
            <input type="text" id="dp-tools-path" class="input-field font-mono" required>
          </div>
          <div class="form-group">
            <label for="dp-hook-url">URL de <code>simply_hook_executor</code></label>
            <input type="text" id="dp-hook-url" class="input-field font-mono" placeholder="http://127.0.0.1:8080">
          </div>
          <div class="form-group">
            <label for="dp-hook-key">API Key <code>simply_hook_executor</code> <span id="dp-hook-key-status" class="badge"></span></label>
            <input type="password" id="dp-hook-key" class="input-field font-mono" placeholder="Laisser vide pour conserver la clé actuelle">
          </div>
          <div class="form-group">
            <label for="dp-hook-secret">Signing Secret <code>simply_hook_executor</code> <span id="dp-hook-secret-status" class="badge"></span></label>
            <input type="password" id="dp-hook-secret" class="input-field font-mono" placeholder="Laisser vide pour conserver le secret actuel">
          </div>
          <div class="form-group">
            <label for="dp-hook-reload">Nom du Hook de Reload Firewall</label>
            <input type="text" id="dp-hook-reload" class="input-field font-mono" required>
          </div>
          <div class="form-group">
            <label for="dp-hook-update">Nom du Hook de Mise à jour Conteneurs</label>
            <input type="text" id="dp-hook-update" class="input-field font-mono" required>
          </div>
        </div>
        <button type="submit" class="btn btn-primary mt-3">Sauvegarder la Configuration d'Exécution</button>
      </form>
    </section>
    ` : (canDeploy ? `
    <section class="card">
      <div class="list-header">
        <h2>Actions Complémentaires</h2>
        <div class="toolbar-group">
          <button type="button" id="btn-deploy-import" class="btn btn-secondary btn-sm">Importer /example</button>
          <button type="button" id="btn-deploy-update-containers" class="btn btn-secondary btn-sm">Hook: Mettre à jour les Conteneurs</button>
        </div>
      </div>
    </section>
    ` : "")}

    <section class="card mt-6">
      <div class="list-header">
        <h2>Aperçu en Temps Réel des 3 Fichiers Générés</h2>
        <div class="toolbar-group">
          <span id="deploy-docker-filter-badge" class="badge"></span>
          <span id="deploy-docker-counts-badge" class="badge"></span>
          <span id="deploy-zone-counts-badge" class="badge"></span>
        </div>
      </div>

      <h3 class="deploy-preview-heading-first">1. <code id="deploy-output-dir-1"></code></h3>
      <pre id="deploy-preview-settings" class="code-preview"></pre>

      <h3 class="deploy-preview-heading">2. <code id="deploy-output-dir-2"></code></h3>
      <pre id="deploy-preview-special" class="code-preview"></pre>

      <h3 class="deploy-preview-heading">3. <code id="deploy-output-dir-3"></code></h3>
      <pre id="deploy-preview-get-list" class="code-preview"></pre>
    </section>
  `);

  if (canEditSettings) {
    setVal("dp-output-dir", settings.output_dir || preview.output_dir || "");
    setVal("dp-docker-endpoint", settings.docker_endpoint || "");
    setVal("dp-tools-path", settings.tools_script_path || "");
    setVal("dp-hook-url", settings.hook_executor_url || "");
    setVal("dp-hook-key", "");
    setVal("dp-hook-secret", "");
    setVal("dp-hook-reload", settings.hook_reload_name || "");
    setVal("dp-hook-update", settings.hook_update_containers_name || "");

    const keySt = document.getElementById("dp-hook-key-status");
    if (keySt) {
      keySt.className = `badge ${settings.has_hook_api_key ? "badge-running" : "badge-stopped"}`;
      keySt.textContent = settings.has_hook_api_key ? "Configurée (chiffrée)" : "Non configurée";
    }
    const secSt = document.getElementById("dp-hook-secret-status");
    if (secSt) {
      secSt.className = `badge ${settings.has_hook_signing_secret ? "badge-running" : "badge-stopped"}`;
      secSt.textContent = settings.has_hook_signing_secret ? "Configuré (chiffré)" : "Non configuré";
    }
  }

  const filterBadge = document.getElementById("deploy-docker-filter-badge");
  if (filterBadge) {
    filterBadge.className = `badge ${preview.docker_filter_active ? "badge-running" : "badge-unknown"}`;
    filterBadge.textContent = `Filtrage Docker Live: ${preview.docker_filter_active ? "ACTIF" : "DÉMON INJOIGNABLE (toutes règles actives incluses)"}`;
  }
  const dkCounts = document.getElementById("deploy-docker-counts-badge");
  if (dkCounts) dkCounts.textContent = `Flux Docker: ${preview.active_docker_inter_rules} actifs / ${preview.skipped_docker_inter_rules} omis`;
  const zCounts = document.getElementById("deploy-zone-counts-badge");
  if (zCounts) zCounts.textContent = `Zones: ${preview.active_zone_rules} actives / ${preview.skipped_zone_rules} omises`;

  const outDir = preview.output_dir || "";
  [
    ["deploy-output-dir-1", `${outDir}/firewall.settings`, "deploy-preview-settings", preview.firewall_settings || ""],
    ["deploy-output-dir-2", `${outDir}/firewall.rules.special`, "deploy-preview-special", preview.firewall_rules_special || ""],
    ["deploy-output-dir-3", `${outDir}/firewall.get.list`, "deploy-preview-get-list", preview.firewall_get_list || ""],
  ].forEach(([pathId, pathText, preId, content]) => {
    const pathEl = document.getElementById(pathId);
    if (pathEl) pathEl.textContent = pathText;
    const preEl = document.getElementById(preId);
    if (preEl) preEl.textContent = content;
  });
}

/* ---------------------------------------------------------------------- *
 * Tab 6: API Keys & Permissions
 * ---------------------------------------------------------------------- */

function ensureKeysDelegation(panel) {
  bindPanelDelegation(panel, {
    onClick: (e) => {
      if (!(me?.is_master || me?.can_manage_keys)) return;
      if (e.target.closest("#new-key-btn")) {
        showKeyForm(null);
        return;
      }
      const editBtn = e.target.closest("[data-edit-key]");
      if (editBtn) {
        const target = cachedKeys.find((k) => k.id === editBtn.dataset.editKey);
        if (target) showKeyForm(target);
        return;
      }
      const rotKeyBtn = e.target.closest("[data-rotate-key]");
      if (rotKeyBtn && confirm("Rotate this API key? The previous key will stop working immediately.")) {
        submitAndRefresh({
          action: () => client.post(`/api/keys/${rotKeyBtn.dataset.rotateKey}/rotate`),
          errorPrefix: "Rotate failed: ",
          refresh: renderKeysTab,
          onSuccess: (res) => showIssuedSecretBanner("Key Rotated", res.raw_key || res.plaintext_key || res.api_key, null),
        });
        return;
      }
      const rotSecBtn = e.target.closest("[data-rotate-secret]");
      if (rotSecBtn && confirm("Rotate this key's HMAC signing secret?")) {
        submitAndRefresh({
          action: () => client.post(`/api/keys/${rotSecBtn.dataset.rotateSecret}/rotate-secret`),
          errorPrefix: "Rotate secret failed: ",
          onSuccess: (res) => showIssuedSecretBanner("Rotated Signing Secret", null, res.signing_secret),
        });
        return;
      }
      const delBtn = e.target.closest("[data-delete-key]");
      if (delBtn && confirm("Revoke and delete this API key?")) {
        submitAndRefresh({
          action: () => client.del(`/api/keys/${delBtn.dataset.deleteKey}`),
          successMessage: "API key deleted",
          errorPrefix: "Delete failed: ",
          refresh: renderKeysTab,
        });
      }
    },
  });
}

async function renderKeysTab() {
  const panel = document.getElementById("tab-keys");
  if (!panel) return;
  if (!canAccessTab(me, "keys")) {
    panel.innerHTML = '<section class="card"><p class="empty-state">Missing <code>can_manage_keys</code> permission.</p></section>';
    delete panel.dataset.permKey;
    return;
  }
  ensureKeysDelegation(panel);
  const keys = await client.get("/api/keys");
  cachedKeys = keys;
  const canManage = Boolean(me?.is_master || me?.can_manage_keys);

  ensurePanelShell(panel, String(canManage), () => `
    <section class="card">
      <div class="list-header">
        <h2>API Keys &amp; Permissions</h2>
        ${canManage ? `<button type="button" class="btn btn-primary" id="new-key-btn">+ New Key</button>` : ""}
      </div>
      <div id="key-credentials-banner"></div>
      <div class="table-container">
        <table class="data-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Prefix</th>
              <th>Tier</th>
              <th>Global Rights</th>
              <th>Bound IPs</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody id="keys-tbody"></tbody>
        </table>
      </div>
    </section>
  `);

  const tbody = document.getElementById("keys-tbody");
  if (tbody) {
    tbody.innerHTML = keys.length
      ? keys.map((k) => renderKeyRow(k, canManage)).join("")
      : `<tr><td colspan="6" class="empty-state">No keys visible.</td></tr>`;
  }
}

function keyScopes(k) {
  const scopes = [
    k.is_master && "Master",
    (k.is_master || k.can_manage_keys) && "can_manage_keys",
    (k.is_master || k.can_manage_settings) && "can_manage_settings",
    (k.is_master || k.can_manage_special_rules) && "can_manage_special_rules",
    (k.is_master || k.can_manage_blocklists) && "can_manage_blocklists",
    (k.is_master || k.can_deploy_and_reload) && "can_deploy_and_reload",
  ]
    .filter(Boolean)
    .map((s) => `<span class="badge badge-scope${s === "Master" ? " badge-scope-master" : ""}">${escapeHtml(s)}</span>`)
    .join("");
  return scopes ? `<div class="scope-badges">${scopes}</div>` : '<span class="text-muted text-sm">none</span>';
}

function renderKeyRow(k, canManage) {
  const tier = describeTier(k);
  return `<tr>
    <td><strong>${escapeHtml(k.name)}</strong></td>
    <td class="font-mono text-muted text-sm">${escapeHtml(k.prefix)}…</td>
    <td><span class="badge badge-tier badge-tier-${tier.tier}">${escapeHtml(tier.label)}</span></td>
    <td>${keyScopes(k)}</td>
    <td class="font-mono text-sm">${escapeHtml(k.bound_ips || "any")}</td>
    <td class="row-actions">
      ${canManage ? `<div class="row-actions-group">
        <button type="button" class="btn btn-secondary btn-sm" data-edit-key="${escapeHtml(k.id)}">${k.is_master ? "Edit Bound IPs" : "Edit"}</button>
        ${!k.is_master ? `
          <button type="button" class="btn btn-secondary btn-sm" data-rotate-key="${escapeHtml(k.id)}">Rotate Key</button>
          <button type="button" class="btn btn-secondary btn-sm" data-rotate-secret="${escapeHtml(k.id)}">Rotate Secret</button>
          <button type="button" class="btn btn-danger btn-sm" data-delete-key="${escapeHtml(k.id)}">Delete</button>
        ` : ""}
      </div>` : "—"}
    </td>
  </tr>`;
}

let currentEditingKey = null;

function showIssuedSecretBanner(title, apiKey, signingSecret) {
  const modal = document.getElementById("secret-reveal-modal");
  const keyRow = document.getElementById("secret-reveal-key-row");
  const keyVal = document.getElementById("secret-reveal-key-val");
  const secretRow = document.getElementById("secret-reveal-secret-row");
  const secretVal = document.getElementById("secret-reveal-secret-val");

  if (keyRow && keyVal) {
    keyRow.classList.toggle("hidden", !apiKey);
    if (apiKey) keyVal.textContent = apiKey;
  }
  if (secretRow && secretVal) {
    secretRow.classList.toggle("hidden", !signingSecret);
    if (signingSecret) secretVal.textContent = signingSecret;
  }
  if (modal) openEditorModal(modal, title, null, "secret-reveal-done");
}

function showKeyForm(existing) {
  currentEditingKey = existing || null;
  const isMasterTarget = Boolean(existing?.is_master);
  const modal = document.getElementById("create-key-modal");
  const nameInput = document.getElementById("kf-name");
  const submitBtn = document.getElementById("kf-submit-btn");
  const scopesGrid = document.getElementById("kf-scopes-grid");
  const scopesNote = document.getElementById("kf-scopes-note");

  if (submitBtn) submitBtn.textContent = existing ? "Save Changes" : "Create Key";
  if (nameInput) {
    nameInput.value = existing?.name || "";
    nameInput.disabled = isMasterTarget;
  }
  setVal("kf-bound-ips", existing?.bound_ips || "");

  if (me?.is_master && !isMasterTarget) {
    if (scopesGrid) {
      scopesGrid.classList.remove("hidden");
      [
        ["kf-manage-keys", "can_manage_keys"],
        ["kf-manage-settings", "can_manage_settings"],
        ["kf-manage-special", "can_manage_special_rules"],
        ["kf-manage-blocklists", "can_manage_blocklists"],
        ["kf-deploy", "can_deploy_and_reload"],
      ].forEach(([id, field]) => {
        const cb = document.getElementById(id);
        if (cb) cb.checked = Boolean(existing?.[field]);
      });
    }
    if (scopesNote) scopesNote.classList.add("hidden");
  } else {
    if (scopesGrid) scopesGrid.classList.add("hidden");
    if (scopesNote) {
      scopesNote.classList.remove("hidden");
      scopesNote.textContent = isMasterTarget
        ? "Master key permissions are immutable; only bound_ips may be updated."
        : "Only the Master key may grant global scopes (R4). Keys you create are Daughter keys holding no management scopes.";
    }
  }

  if (modal) openEditorModal(modal, existing ? `Edit Key: ${existing.name}` : "Create API Key", null, "kf-cancel");
}

/* ---------------------------------------------------------------------- *
 * Tab: System Settings (Master only)
 * ---------------------------------------------------------------------- */

async function renderSystemSettingsTab() {
  const panel = document.getElementById("tab-system-settings");
  if (!panel) return;
  const grid = document.getElementById("system-settings-grid");
  if (!grid) return;
  if (!me?.is_master) {
    grid.innerHTML = '<div class="empty-state">System settings are visible to the Master key only.</div>';
    return;
  }
  const s = await client.get("/api/system/settings");
  const item = (label, value) => `
    <div class="kv-item">
      <span class="kv-key">${escapeHtml(label)}</span>
      <span class="kv-value">${value}</span>
    </div>
  `;
  const trustedProxiesDisplay = (s.trusted_proxies && s.trusted_proxies.length > 0)
    ? `<div class="tag-list">${s.trusted_proxies.map((p) => `<span class="badge badge-scope font-mono">${escapeHtml(p)}</span>`).join(' ')}</div>`
    : '<span class="text-muted">None configured</span>';

  grid.innerHTML = [
    item("Trusted Proxies", trustedProxiesDisplay),
    item("Secrets at rest", s.encryption_enabled
      ? '<span class="badge badge-success">encrypted</span>'
      : '<span class="badge badge-timeout">unencrypted</span>'),
    item("Firewall Output Dir", `<span class="font-mono">${escapeHtml(s.output_dir)}</span>`),
    item("Hook Executor URL", s.hook_executor_url ? `<span class="font-mono">${escapeHtml(s.hook_executor_url)}</span>` : '<span class="text-muted">Not configured</span>'),
    item("Zone Rules", s.zone_rules_count),
    item("Docker Inter-Rules", s.docker_rules_count),
    item("Blocklists", s.blocklists_count),
    item("Special Rules", s.special_rules_count),
    item("API Keys", s.api_key_count),
    item("Audit Logs stored", s.audit_log_count),
  ].join("");
}

/* ---------------------------------------------------------------------- *
 * Tab: Standardized Audit Logs
 * ---------------------------------------------------------------------- */

let auditFilterState = { action: "", client_ip: "", api_key: "", since: "", until: "", page: 1, limit: 50 };
let auditControlsConfigured = false;
let lastAuditLogCount = 0;

function setupAuditControls() {
  if (auditControlsConfigured) return;
  const searchBtn = document.getElementById("audit-search-btn");
  const clearBtn = document.getElementById("audit-clear-btn");
  const prevBtn = document.getElementById("audit-btn-prev");
  const nextBtn = document.getElementById("audit-btn-next");
  const actionFilter = document.getElementById("audit-action-filter");
  const ipFilter = document.getElementById("audit-ip-filter");
  const keyFilter = document.getElementById("audit-key-filter");
  const sinceFilter = document.getElementById("audit-since-filter");
  const untilFilter = document.getElementById("audit-until-filter");

  if (!searchBtn) return;
  auditControlsConfigured = true;

  const triggerSearch = async () => {
    auditFilterState.action = actionFilter ? actionFilter.value.trim() : "";
    auditFilterState.client_ip = ipFilter ? ipFilter.value.trim() : "";
    auditFilterState.api_key = keyFilter ? keyFilter.value.trim() : "";
    auditFilterState.since = sinceFilter ? sinceFilter.value : "";
    auditFilterState.until = untilFilter ? untilFilter.value : "";
    auditFilterState.page = 1;
    await renderAuditLogsTab();
  };

  searchBtn.addEventListener("click", triggerSearch);
  if (clearBtn) {
    clearBtn.addEventListener("click", async () => {
      if (actionFilter) actionFilter.value = "";
      if (ipFilter) ipFilter.value = "";
      if (keyFilter) keyFilter.value = "";
      if (sinceFilter) sinceFilter.value = "";
      if (untilFilter) untilFilter.value = "";
      auditFilterState = { action: "", client_ip: "", api_key: "", since: "", until: "", page: 1, limit: 50 };
      await renderAuditLogsTab();
    });
  }
  if (sinceFilter) sinceFilter.addEventListener("change", triggerSearch);
  if (untilFilter) untilFilter.addEventListener("change", triggerSearch);
  [actionFilter, ipFilter, keyFilter].forEach((el) => {
    if (el) {
      el.addEventListener("keydown", async (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          await triggerSearch();
        }
      });
    }
  });

  if (prevBtn) {
    prevBtn.addEventListener("click", async () => {
      if (auditFilterState.page > 1) {
        auditFilterState.page--;
        await renderAuditLogsTab();
      }
    });
  }
  if (nextBtn) {
    nextBtn.addEventListener("click", async () => {
      if (lastAuditLogCount >= auditFilterState.limit) {
        auditFilterState.page++;
        await renderAuditLogsTab();
      }
    });
  }
}

async function renderAuditLogsTab() {
  const panel = document.getElementById("tab-audit-logs");
  if (!panel) return;
  const tbody = document.getElementById("audit-logs-table-body");
  if (!me?.is_master) {
    if (tbody) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">Audit logs are visible to the Master key only.</td></tr>';
    }
    const prevBtn = document.getElementById("audit-btn-prev");
    const nextBtn = document.getElementById("audit-btn-next");
    if (prevBtn) prevBtn.disabled = true;
    if (nextBtn) nextBtn.disabled = true;
    return;
  }
  setupAuditControls();

  if (tbody) {
    tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">Loading data...</td></tr>';
  }

  const offset = (auditFilterState.page - 1) * auditFilterState.limit;
  const params = new URLSearchParams({
    limit: String(auditFilterState.limit),
    offset: String(offset),
  });
  if (auditFilterState.action) params.set("action", auditFilterState.action);
  if (auditFilterState.client_ip) params.set("client_ip", auditFilterState.client_ip);
  if (auditFilterState.api_key) params.set("api_key", auditFilterState.api_key);
  if (auditFilterState.since) {
    try {
      const d = new Date(auditFilterState.since);
      if (!Number.isNaN(d.getTime())) params.set("since", d.toISOString());
    } catch {}
  }
  if (auditFilterState.until) {
    try {
      const d = new Date(auditFilterState.until);
      if (!Number.isNaN(d.getTime())) params.set("until", d.toISOString());
    } catch {}
  }
  const qs = params.toString();
  try {
    const logs = await client.get("/api/audit-logs" + (qs ? "?" + qs : ""));
    lastAuditLogCount = logs.length;
    if (tbody) {
      tbody.innerHTML = logs.length
        ? logs.map(auditRow).join("")
        : '<tr><td colspan="6" class="empty-state">No audit entries matching filter.</td></tr>';
    }
    const prevBtn = document.getElementById("audit-btn-prev");
    const nextBtn = document.getElementById("audit-btn-next");
    const pageIndicator = document.getElementById("audit-page-indicator");
    if (prevBtn) prevBtn.disabled = auditFilterState.page <= 1;
    if (nextBtn) nextBtn.disabled = logs.length < auditFilterState.limit;
    if (pageIndicator) pageIndicator.textContent = `Page ${auditFilterState.page}`;
  } catch (err) {
    if (tbody) {
      tbody.innerHTML = `<tr><td colspan="6" class="text-center text-danger">Failed to load audit logs: ${escapeHtml(err.message)}</td></tr>`;
    }
  }
}

function getActionBadgeClass(action) {
  if (!action) return 'badge-scope';
  const act = String(action).toUpperCase();
  if (/CREATE|ADD|INSERT|REGISTER/.test(act)) return 'badge-action-create badge-success';
  if (/DELETE|DESTROY|REVOKE|REMOVE|PURGE/.test(act)) return 'badge-action-delete badge-danger';
  if (/UPDATE|EDIT|MODIFY|SET|ROTATE|RESTORE|LOCK|UNLOCK|GRANT/.test(act)) return 'badge-action-update badge-warning';
  if (/EXECUTE|TRIGGER|DEPLOY|GENERATE|RELOAD|REFETCH|RUN|TEST|DISPATCH/.test(act)) return 'badge-action-execute badge-info badge-highlight';
  if (/AUTH|LOGIN|SIGNIN|SIGNOUT|TOKEN/.test(act)) return 'badge-action-auth';
  return 'badge-scope';
}

function auditRow(a) {
  const dateStr = a.timestamp ? new Date(a.timestamp).toLocaleString() : "—";
  return `<tr>
    <td class="font-mono text-sm">${escapeHtml(dateStr)}</td>
    <td>${escapeHtml(a.api_key_name || "")} <span class="font-mono text-muted text-sm">(${escapeHtml(a.api_key_prefix || "")})</span></td>
    <td class="font-mono text-sm">${escapeHtml(a.client_ip || "")}</td>
    <td><span class="badge ${getActionBadgeClass(a.action)}">${escapeHtml(a.action)}</span></td>
    <td class="text-sm">${escapeHtml(a.target_resource || "—")}</td>
    <td class="text-muted text-sm">${escapeHtml(a.details || "—")}</td>
  </tr>`;
}

/* ---------------------------------------------------------------------- *
 * Auto-restore session on reload
 * ---------------------------------------------------------------------- */

(async function autoRestoreSession() {
  if (window.location.protocol === 'file:') {
    showLoginError(
      "This dashboard must be opened through the daemon's own web server (http:// or https://), " +
      "not as a local file — opening index.html directly blocks every request this page makes."
    );
    document.getElementById("login-form")?.querySelectorAll("input, button")
      ?.forEach((el) => { el.disabled = true; });
    return;
  }

  const saved = loadSessionCredentials();
  if (!saved) return;
  try {
    await attemptSignIn(saved.apiKey, saved.signingSecret);
  } catch {
    client = null;
    me = null;
    clearSessionCredentials();
  }
})();
