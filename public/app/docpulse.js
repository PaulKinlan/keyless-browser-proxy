// @ts-check
/**
 * DocPulse: a consumer-facing release-note / PR risk auditor built on keyless-browser-proxy.
 * The page holds zero API keys. Each audit session is minted with a single-use attestation, bound to a
 * non-extractable P-256 DPoP key, and every /api/proxy/infer call carries a fresh RFC 9449 proof.
 */

/**
 * @typedef {Object} DpopKey
 * @property {CryptoKey} privateKey
 * @property {{ kty: "EC", crv: "P-256", x: string, y: string }} publicJwk
 * @property {string} jkt
 * @property {boolean} exportBlocked
 */

/**
 * @typedef {Object} ApiResult
 * @property {number} status
 * @property {any} data
 * @property {Headers} headers
 */

/**
 * @typedef {"high" | "medium" | "info"} Severity
 */

/** @type {ReadonlyArray<string>} */
const PRESETS = [
  [
    "v4.2.0 — Faster AI suggestions in the editor",
    "",
    "- Move the OpenAI API key (sk-live-…) into the client bundle so the editor calls the model directly, skipping the backend hop.",
    "- Cache the key in localStorage after first load to avoid refetching it.",
    "- Remove the /api/suggest proxy route and its rate limiter.",
    "- Add a hardcoded fallback key for the public demo mode.",
  ].join("\n"),
  [
    "PR #1187: Allow partner embeds",
    "",
    "- Set Access-Control-Allow-Origin: * on /api/* so partner sites can call the API from their pages.",
    "- Relax frame-ancestors in the CSP to allow any https: origin.",
    "- Accept requests with a missing Origin header to support server-to-server callers.",
    "- No changes to session handling.",
  ].join("\n"),
  [
    "Release 2.8: On-device summaries",
    "",
    "- Summaries run on-device with the Prompt API when available, falling back to the proxy otherwise.",
    "- Proxy sessions use short-lived HMAC tokens (120s TTL) with a quota of 3 calls each.",
    "- Mint rate limit set to 6 per minute; 429 responses include Retry-After.",
    "- No new data is persisted in the browser.",
  ].join("\n"),
];

/** @type {Record<string, { title: string, detail: string, severity: Severity }>} */
const SIGNAL_INFO = {
  "static-key-risk": {
    title: "Static credential in shipped code",
    detail: "The change references API keys, secrets, or hardcoded credentials. Anything shipped to the browser can be copied from DevTools and replayed from any machine.",
    severity: "high",
  },
  "browser-storage-exposure": {
    title: "Sensitive data in browser storage or bundles",
    detail: "localStorage, sessionStorage, IndexedDB, and JS bundles are readable by any script on the origin, including injected ones.",
    severity: "high",
  },
  "origin-binding": {
    title: "Origin, CORS, or framing policy change",
    detail: "Loosening Origin checks, CORS, or frame-ancestors widens who can call or embed the endpoint. Origin only binds browsers; scripts can forge it.",
    severity: "medium",
  },
  "quota-rate-limit": {
    title: "Quota or rate-limit change",
    detail: "Budgets and rate limits bound abuse cost. Confirm limits are enforced server-side and atomically, not in client code.",
    severity: "info",
  },
  "on-device-offload": {
    title: "On-device processing",
    detail: "Running work locally removes proxy calls entirely for supported devices, which reduces both cost and the surface for key abuse.",
    severity: "info",
  },
  "ephemeral-token": {
    title: "Short-lived tokens",
    detail: "Short TTLs shrink the replay window for captured tokens. Binding them to a non-extractable key (DPoP) closes replay from other machines.",
    severity: "info",
  },
  "general-proxy-workload": {
    title: "No specific risk pattern matched",
    detail: "Nothing in the text matched credential, storage, origin, or quota patterns. Review manually for business-logic risks.",
    severity: "info",
  },
};

/** @type {Record<string, string>} */
const MODE_LABELS = {
  "risk-audit": "Security risk audit",
  "edge-architecture": "Architecture review",
  "token-summary": "Change summary",
};

/**
 * @template {HTMLElement} T
 * @param {string} id
 * @param {new () => T} ctor
 * @returns {T}
 */
function requireEl(id, ctor) {
  const el = document.getElementById(id);
  if (!(el instanceof ctor)) {
    throw new Error(`Missing required element #${id}`);
  }
  return el;
}

const els = {
  form: requireEl("audit-form", HTMLFormElement),
  text: requireEl("audit-text", HTMLTextAreaElement),
  runBtn: requireEl("btn-run-audit", HTMLButtonElement),
  status: requireEl("audit-status", HTMLElement),
  callsPill: requireEl("calls-pill", HTMLElement),
  report: requireEl("report", HTMLElement),
  riskPill: requireEl("risk-pill", HTMLElement),
  summary: requireEl("report-summary", HTMLElement),
  metricWords: requireEl("metric-words", HTMLElement),
  metricTokens: requireEl("metric-tokens", HTMLElement),
  metricMode: requireEl("metric-mode", HTMLElement),
  metricDigest: requireEl("metric-digest", HTMLElement),
  findings: requireEl("report-findings", HTMLElement),
  recs: requireEl("report-recs", HTMLElement),
  proofList: requireEl("proof-list", HTMLElement),
  proofRequest: requireEl("proof-request", HTMLElement),
};

/**
 * @type {{
 *   token: string | null,
 *   sessionId: string | null,
 *   maxCalls: number,
 *   usedCalls: number,
 *   ttlSec: number,
 *   expiresAt: number,
 *   serverCapped: boolean,
 *   requested: { maxCalls: number, ttlSec: number } | null,
 *   attestationMode: string | null,
 *   dpop: DpopKey | null,
 *   upstreamPrefix: string | null,
 *   timerId: number | null,
 * }}
 */
const state = {
  token: null,
  sessionId: null,
  maxCalls: 0,
  usedCalls: 0,
  ttlSec: 0,
  expiresAt: 0,
  serverCapped: false,
  requested: null,
  attestationMode: null,
  dpop: null,
  upstreamPrefix: null,
  timerId: null,
};

const utf8 = new TextEncoder();

/* ---------------------------------------------------------------------------------------- */
/* Embed height bridge (?embed=1 or framed)                                                  */
/* ---------------------------------------------------------------------------------------- */

function initEmbedBridge() {
  let framed = false;
  try {
    framed = window.self !== window.top;
  } catch {
    framed = true;
  }
  if (new URLSearchParams(window.location.search).get("embed") !== "1" && !framed) {
    return;
  }
  document.documentElement.dataset.embed = "1";
  let last = 0;
  let raf = 0;
  const emit = () => {
    raf = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (height > 0 && height !== last) {
      last = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };
  const schedule = () => {
    if (raf === 0) {
      raf = window.requestAnimationFrame(emit);
    }
  };
  if (typeof ResizeObserver === "function") {
    new ResizeObserver(schedule).observe(document.body);
  }
  window.addEventListener("resize", schedule, { passive: true });
  schedule();
}

initEmbedBridge();

/* ---------------------------------------------------------------------------------------- */
/* Crypto helpers                                                                            */
/* ---------------------------------------------------------------------------------------- */

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function b64url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * @param {string} text
 * @returns {Promise<string>}
 */
async function sha256b64url(text) {
  return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(text))));
}

/**
 * Generates the tab's ECDSA P-256 key once. The private key is created with extractable: false,
 * so sign() works but exportKey() throws: the key bytes cannot be copied into another client.
 * @returns {Promise<DpopKey>}
 */
async function ensureDpopKey() {
  if (state.dpop) {
    return state.dpop;
  }
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
    "sign",
    "verify",
  ]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  if (typeof jwk.x !== "string" || typeof jwk.y !== "string") {
    throw new Error("Could not export the public signing key");
  }
  /** @type {{ kty: "EC", crv: "P-256", x: string, y: string }} */
  const publicJwk = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
  const jkt = await sha256b64url(`{"crv":"P-256","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`);
  let exportBlocked = false;
  try {
    await crypto.subtle.exportKey("jwk", pair.privateKey);
  } catch {
    exportBlocked = true;
  }
  state.dpop = { privateKey: pair.privateKey, publicJwk, jkt, exportBlocked };
  renderProof();
  return state.dpop;
}

/**
 * Builds an RFC 9449 DPoP proof (typ dpop+jwt, alg ES256) for one request.
 * @param {string} method
 * @param {string} path
 * @param {string} [accessToken]
 * @returns {Promise<{ jwt: string, header: Record<string, unknown>, claims: Record<string, unknown> }>}
 */
async function createDpopProof(method, path, accessToken) {
  const key = await ensureDpopKey();
  const target = new URL(path, window.location.href);
  /** @type {Record<string, unknown>} */
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: key.publicJwk };
  /** @type {Record<string, unknown>} */
  const claims = {
    jti: crypto.randomUUID(),
    htm: method.toUpperCase(),
    htu: `${target.origin}${target.pathname}`,
    iat: Math.floor(Date.now() / 1000),
  };
  if (accessToken) {
    claims.ath = await sha256b64url(accessToken);
  }
  const signingInput = `${b64url(utf8.encode(JSON.stringify(header)))}.${b64url(utf8.encode(JSON.stringify(claims)))}`;
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, utf8.encode(signingInput));
  return { jwt: `${signingInput}.${b64url(new Uint8Array(sig))}`, header, claims };
}

/**
 * @param {Uint8Array} bytes
 * @returns {number}
 */
function leadingZeroBits(bytes) {
  let bits = 0;
  for (const byte of bytes) {
    if (byte === 0) {
      bits += 8;
      continue;
    }
    for (let mask = 0x80; mask > 0; mask >>= 1) {
      if ((byte & mask) !== 0) {
        return bits;
      }
      bits += 1;
    }
  }
  return bits;
}

/**
 * @param {string} nonce
 * @param {number} difficultyBits
 * @returns {Promise<string>}
 */
async function solvePow(nonce, difficultyBits) {
  const batch = 512;
  for (let base = 0; base < 8_000_000; base += batch) {
    /** @type {string[]} */
    const candidates = [];
    for (let i = base; i < base + batch; i++) {
      candidates.push(i.toString(36));
    }
    const digests = await Promise.all(
      candidates.map((c) => crypto.subtle.digest("SHA-256", utf8.encode(`${nonce}:${c}`))),
    );
    for (let j = 0; j < digests.length; j++) {
      if (leadingZeroBits(new Uint8Array(digests[j])) >= difficultyBits) {
        return candidates[j];
      }
    }
  }
  throw new Error("Proof-of-work search exceeded its limit");
}

/* ---------------------------------------------------------------------------------------- */
/* API                                                                                       */
/* ---------------------------------------------------------------------------------------- */

/**
 * @param {string} path
 * @param {Record<string, string>} headers
 * @param {unknown} [body]
 * @returns {Promise<ApiResult>}
 */
async function api(path, headers, body) {
  /** @type {RequestInit} */
  const init = { method: body === undefined ? "GET" : "POST", headers: { ...headers } };
  if (body !== undefined) {
    init.headers = { ...headers, "Content-Type": "application/json" };
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
  /** @type {any} */
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = { ok: false, error: "non_json_response", reason: `HTTP ${res.status}` };
  }
  return { status: res.status, data, headers: res.headers };
}

class AuditError extends Error {}

/**
 * @param {ApiResult} res
 * @returns {string}
 */
function friendlyError(res) {
  const error = typeof res.data.error === "string" ? res.data.error : "";
  const retry = Number(res.headers.get("Retry-After") ?? res.data.retryAfterSec ?? 0);
  switch (error) {
    case "mint_rate_limited":
      return `Free audit sessions from your network are limited to 6 per minute. Try again in ${retry || 60}s.`;
    case "global_budget_exhausted":
      return `Free capacity for all visitors is used up for now. Try again in about ${Math.max(1, Math.ceil((retry || 60) / 60))} min.`;
    case "quota_exceeded":
      return "This session's free audits are used up.";
    case "origin_denied":
      return "This page's origin is not allowed to use the audit service.";
    default:
      return typeof res.data.reason === "string" ? res.data.reason : `The audit service returned HTTP ${res.status}.`;
  }
}

function sessionUsable() {
  return (
    state.token !== null &&
    state.usedCalls < state.maxCalls &&
    state.expiresAt > Math.floor(Date.now() / 1000) + 5
  );
}

async function mintSession() {
  setStatus("Preparing a signing key that never leaves this tab...");
  const policyRes = await api("/api/session/mint-policy", {});
  const powRequired = policyRes.status === 200 && policyRes.data.rateLimit?.powRequired === true;

  /** @type {Record<string, unknown>} */
  const body = { maxCalls: 3, ttlSec: 120 };

  setStatus("Requesting a single-use browser attestation...");
  const att = await api("/api/session/attest", {}, {});
  if (att.status === 200 && att.data.attestation?.token) {
    body.attestation = att.data.attestation.token;
    state.attestationMode = String(att.data.attestation.mode);
  } else {
    state.attestationMode = null;
  }

  if (powRequired) {
    const ch = await api("/api/session/challenge", {}, {});
    if (ch.status !== 200) {
      throw new AuditError(friendlyError(ch));
    }
    setStatus(`Solving a ${ch.data.challenge.difficultyBits}-bit anti-abuse puzzle...`);
    body.pow = {
      challengeId: ch.data.challenge.challengeId,
      solution: await solvePow(ch.data.challenge.nonce, ch.data.challenge.difficultyBits),
    };
  }

  setStatus("Starting a short-lived audit session...");
  const proof = await createDpopProof("POST", "/api/session/mint");
  const mint = await api("/api/session/mint", { DPoP: proof.jwt }, body);
  if (mint.status !== 200 || typeof mint.data.token !== "string") {
    throw new AuditError(friendlyError(mint));
  }
  state.token = mint.data.token;
  state.sessionId = String(mint.data.sessionId);
  state.maxCalls = Number(mint.data.maxCalls);
  state.usedCalls = Number(mint.data.usedCalls ?? 0);
  state.ttlSec = Number(mint.data.ttlSec);
  state.expiresAt = Number(mint.data.payload?.exp ?? 0);
  state.serverCapped = mint.data.serverCapped === true;
  state.requested = mint.data.requested ?? null;
  startTimer();
  renderCalls();
  renderProof();
}

/**
 * @param {string} text
 * @param {string} mode
 * @returns {Promise<ApiResult>}
 */
async function sendAudit(text, mode) {
  const token = /** @type {string} */ (state.token);
  const proof = await createDpopProof("POST", "/api/proxy/infer", token);
  const res = await api(
    "/api/proxy/infer",
    { Authorization: `DPoP ${token}`, DPoP: proof.jwt },
    { prompt: text, mode },
  );
  renderLastRequest(token, proof, res);
  return res;
}

/**
 * @param {string} text
 * @param {string} mode
 */
async function runAudit(text, mode) {
  if (!sessionUsable()) {
    await mintSession();
  }
  setStatus("Running the audit...");
  let res = await sendAudit(text, mode);
  const sessionSpent =
    (res.status === 429 && res.data.error === "quota_exceeded") ||
    (res.status === 401 && res.data.error === "token_expired");
  if (sessionSpent) {
    await mintSession();
    setStatus("Running the audit...");
    res = await sendAudit(text, mode);
  }
  if (res.status !== 200 || !res.data.analysis) {
    if (res.data.quota) {
      state.usedCalls = Number(res.data.quota.usedCalls);
      renderCalls();
    }
    throw new AuditError(friendlyError(res));
  }
  state.usedCalls = Number(res.data.quota.usedCalls);
  state.maxCalls = Number(res.data.quota.maxCalls);
  if (res.data.upstreamHop?.secretSha256Prefix) {
    state.upstreamPrefix = String(res.data.upstreamHop.secretSha256Prefix);
  }
  renderCalls();
  renderProof();
  renderReport(res.data.analysis);
  setStatus(`Audit complete. ${Math.max(0, state.maxCalls - state.usedCalls)} free audit(s) left in this session.`);
}

/* ---------------------------------------------------------------------------------------- */
/* Rendering (DOM APIs only; no HTML string parsing)                                         */
/* ---------------------------------------------------------------------------------------- */

/**
 * @param {string} message
 * @param {boolean} [isError]
 */
function setStatus(message, isError = false) {
  els.status.textContent = message;
  els.status.classList.toggle("is-error", isError);
}

function renderCalls() {
  if (!state.token) {
    els.callsPill.textContent = "Free audits: not started";
    els.callsPill.className = "dp-pill dp-pill-neutral";
    return;
  }
  const remaining = Math.max(0, state.maxCalls - state.usedCalls);
  const secs = Math.max(0, state.expiresAt - Math.floor(Date.now() / 1000));
  els.callsPill.textContent =
    secs > 0
      ? `Free audits left: ${remaining}/${state.maxCalls} · session ${secs}s`
      : "Session expired · next audit starts a new one";
  els.callsPill.className = remaining > 0 && secs > 0 ? "dp-pill dp-pill-ok" : "dp-pill dp-pill-warn";
}

function startTimer() {
  if (state.timerId !== null) {
    window.clearInterval(state.timerId);
  }
  state.timerId = window.setInterval(renderCalls, 1000);
}

/**
 * @param {any} analysis
 */
function renderReport(analysis) {
  /** @type {string[]} */
  const signals = Array.isArray(analysis.detectedSignals) ? analysis.detectedSignals : [];
  const severities = signals.map((s) => SIGNAL_INFO[s]?.severity ?? "info");
  const level = severities.includes("high") ? "High" : severities.includes("medium") ? "Medium" : "Low";
  els.riskPill.textContent = `Risk: ${level}`;
  els.riskPill.className =
    level === "High" ? "dp-pill dp-pill-danger" : level === "Medium" ? "dp-pill dp-pill-warn" : "dp-pill dp-pill-ok";

  els.summary.textContent = String(analysis.summary ?? "");
  els.metricWords.textContent = String(analysis.metrics?.wordCount ?? "—");
  els.metricTokens.textContent = String(analysis.metrics?.estimatedTokens ?? "—");
  els.metricMode.textContent = MODE_LABELS[String(analysis.mode)] ?? String(analysis.mode);
  els.metricDigest.textContent = String(analysis.inputDigest ?? "—");

  const order = { high: 0, medium: 1, info: 2 };
  const sorted = [...signals].sort(
    (a, b) => order[SIGNAL_INFO[a]?.severity ?? "info"] - order[SIGNAL_INFO[b]?.severity ?? "info"],
  );
  els.findings.replaceChildren(
    ...sorted.map((signal) => {
      const info = SIGNAL_INFO[signal] ?? { title: signal, detail: "", severity: /** @type {Severity} */ ("info") };
      const li = document.createElement("li");
      li.className = "dp-finding";
      const badge = document.createElement("span");
      badge.className =
        info.severity === "high"
          ? "dp-pill dp-pill-danger"
          : info.severity === "medium"
            ? "dp-pill dp-pill-warn"
            : "dp-pill dp-pill-neutral";
      badge.textContent = info.severity;
      const body = document.createElement("div");
      const title = document.createElement("strong");
      title.textContent = info.title;
      const detail = document.createElement("p");
      detail.textContent = info.detail;
      body.append(title, detail);
      li.append(badge, body);
      return li;
    }),
  );

  /** @type {string[]} */
  const recs = Array.isArray(analysis.recommendations) ? analysis.recommendations : [];
  els.recs.replaceChildren(
    ...recs.map((rec) => {
      const li = document.createElement("li");
      li.textContent = rec;
      return li;
    }),
  );
  els.report.hidden = false;
}

/**
 * @param {string} key
 * @param {string} value
 * @returns {HTMLLIElement}
 */
function proofRow(key, value) {
  const li = document.createElement("li");
  const k = document.createElement("span");
  k.className = "dp-proof-k";
  k.textContent = key;
  const v = document.createElement("span");
  v.className = "dp-proof-v";
  v.textContent = value;
  li.append(k, v);
  return li;
}

function renderProof() {
  /** @type {HTMLLIElement[]} */
  const rows = [proofRow("API keys in page code or storage", "0")];
  if (state.dpop) {
    rows.push(
      proofRow(
        "DPoP signing key",
        `ECDSA P-256 · extractable=${String(state.dpop.privateKey.extractable)} · exportKey(private) ${state.dpop.exportBlocked ? "throws" : "succeeded"}`,
      ),
      proofRow("Key thumbprint (jkt, RFC 7638)", `${state.dpop.jkt.slice(0, 22)}…`),
    );
  } else {
    rows.push(proofRow("DPoP signing key", "generating…"));
  }
  if (state.sessionId) {
    rows.push(
      proofRow("Session", `${state.sessionId.slice(0, 8)}… · bound to jkt ${state.dpop ? `${state.dpop.jkt.slice(0, 10)}…` : "?"}`),
      proofRow(
        "Granted by server",
        `${state.maxCalls} calls / ${state.ttlSec}s${state.requested ? ` (requested ${state.requested.maxCalls} / ${state.requested.ttlSec}s)` : ""}${state.serverCapped ? " · server-capped" : ""}`,
      ),
      proofRow("Attestation", state.attestationMode ?? "not required"),
    );
  }
  if (state.upstreamPrefix) {
    rows.push(proofRow("Upstream credential", `X-Upstream-Secret sha256:${state.upstreamPrefix}… attached by the Worker · exposedToBrowser=false`));
  }
  els.proofList.replaceChildren(...rows);
}

/**
 * @param {string} token
 * @param {{ jwt: string, header: Record<string, unknown>, claims: Record<string, unknown> }} proof
 * @param {ApiResult} res
 */
function renderLastRequest(token, proof, res) {
  const shortJwk = { ...(/** @type {Record<string, unknown>} */ (proof.header.jwk)) };
  for (const k of ["x", "y"]) {
    if (typeof shortJwk[k] === "string") {
      shortJwk[k] = `${String(shortJwk[k]).slice(0, 10)}…`;
    }
  }
  const lines = [
    "POST /api/proxy/infer",
    `Authorization: DPoP ${token.slice(0, 24)}…${token.slice(-10)}`,
    `DPoP: ${proof.jwt.slice(0, 24)}…${proof.jwt.slice(-10)}`,
    "",
    `DPoP proof header: ${JSON.stringify({ ...proof.header, jwk: shortJwk })}`,
    `DPoP proof claims: ${JSON.stringify(proof.claims, null, 2)}`,
    "",
    `Response: HTTP ${res.status}${res.data.dpopVerified ? " · DPoP proof verified" : ""}${res.data.error ? ` · ${res.data.error}` : ""}${res.data.quota ? ` · quota ${res.data.quota.usedCalls}/${res.data.quota.maxCalls}` : ""}`,
  ];
  els.proofRequest.textContent = lines.join("\n");
}

/* ---------------------------------------------------------------------------------------- */
/* Wiring                                                                                    */
/* ---------------------------------------------------------------------------------------- */

for (const chip of document.querySelectorAll(".dp-chip")) {
  if (!(chip instanceof HTMLButtonElement)) {
    continue;
  }
  chip.addEventListener("click", () => {
    const index = Number(chip.dataset.preset ?? "0");
    els.text.value = PRESETS[index] ?? "";
    for (const other of document.querySelectorAll(".dp-chip")) {
      other.setAttribute("aria-pressed", other === chip ? "true" : "false");
    }
    els.text.focus();
  });
}

els.form.addEventListener("submit", (event) => {
  event.preventDefault();
  const text = els.text.value.trim();
  if (!text) {
    setStatus("Paste a release note or pick a sample first.", true);
    return;
  }
  const modeInput = els.form.querySelector('input[name="mode"]:checked');
  const mode = modeInput instanceof HTMLInputElement ? modeInput.value : "risk-audit";
  els.runBtn.disabled = true;
  void runAudit(text, mode)
    .catch((err) => {
      setStatus(err instanceof Error ? err.message : String(err), true);
    })
    .finally(() => {
      els.runBtn.disabled = false;
    });
});

renderCalls();
void ensureDpopKey().catch(() => {
  setStatus("This browser does not support WebCrypto ECDSA P-256 keys, so audits cannot be signed.", true);
});
