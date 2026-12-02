// @ts-check
import { highlightElement, tokenizeCode } from "/lib/syntax-highlight.js";

/**
 * @typedef {Object} TokenPayload
 * @property {string} jti
 * @property {string} sid
 * @property {string} org
 * @property {number} max
 * @property {number} iat
 * @property {number} exp
 */

/**
 * @typedef {Object} AuditEntry
 * @property {number} seq
 * @property {number} ts
 * @property {string} eventType
 * @property {number} statusCode
 * @property {string} code
 * @property {string} origin
 * @property {string | null} tokenId
 * @property {string} detail
 */

/**
 * @typedef {Object} RateLimitStatus
 * @property {number} mintCount
 * @property {number} maxMints
 * @property {number} remainingMints
 * @property {number} windowSec
 * @property {number} windowResetAt
 * @property {boolean} powRequired
 */

/**
 * @typedef {Object} WireEntry
 * @property {string} timestamp
 * @property {string} method
 * @property {string} path
 * @property {Record<string, string>} requestHeaders
 * @property {unknown} requestBody
 * @property {number} status
 * @property {Record<string, string | null>} responseHeaders
 * @property {unknown} responseBody
 */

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

/**
 * @returns {boolean}
 */
function initEmbedBridge() {
  const params = new URLSearchParams(window.location.search);
  let isFramed = false;
  try {
    isFramed = window.self !== window.top;
  } catch {
    isFramed = true;
  }
  const isEmbed = params.get("embed") === "1" || isFramed;
  if (!isEmbed) {
    return false;
  }

  document.documentElement.dataset.embed = "1";

  let lastPostedHeight = 0;
  let rafId = 0;

  const emitHeight = () => {
    rafId = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (height > 0 && height !== lastPostedHeight) {
      lastPostedHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };

  const scheduleEmit = () => {
    if (rafId !== 0) {
      return;
    }
    rafId = window.requestAnimationFrame(emitHeight);
  };

  if (typeof ResizeObserver === "function" && document.body) {
    const ro = new ResizeObserver(scheduleEmit);
    ro.observe(document.body);
  }
  window.addEventListener("load", scheduleEmit, { passive: true });
  window.addEventListener("resize", scheduleEmit, { passive: true });
  scheduleEmit();
  return true;
}

initEmbedBridge();

/**
 * @type {{
 *   sessionId: string | null,
 *   token: string | null,
 *   payload: TokenPayload | null,
 *   maxCalls: number,
 *   usedCalls: number,
 *   expiresAt: number,
 *   powRequired: boolean,
 *   rateLimit: RateLimitStatus | null,
 *   wireEntries: WireEntry[],
 *   ttlTimerId: number | null,
 * }}
 */
const state = {
  sessionId: null,
  token: null,
  payload: null,
  maxCalls: 0,
  usedCalls: 0,
  expiresAt: 0,
  powRequired: false,
  rateLimit: null,
  wireEntries: [],
  ttlTimerId: null,
};

const els = {
  runStatus: requireEl("run-status", HTMLElement),
  mintForm: requireEl("mint-form", HTMLFormElement),
  inferForm: requireEl("infer-form", HTMLFormElement),
  togglePowGate: requireEl("toggle-pow-gate", HTMLInputElement),
  valMintBudget: requireEl("val-mint-budget", HTMLElement),
  inputMaxCalls: requireEl("input-max-calls", HTMLInputElement),
  inputTtlSec: requireEl("input-ttl-sec", HTMLInputElement),
  selectMode: requireEl("select-mode", HTMLSelectElement),
  inputPrompt: requireEl("input-prompt", HTMLTextAreaElement),
  btnMintCustom: requireEl("btn-mint-custom", HTMLButtonElement),
  btnRefreshLedger: requireEl("btn-refresh-ledger", HTMLButtonElement),
  btnRunInfer: requireEl("btn-run-infer", HTMLButtonElement),
  btnSimTamper: requireEl("btn-sim-tamper", HTMLButtonElement),
  btnSimOrigin: requireEl("btn-sim-origin", HTMLButtonElement),
  btnSimUnauth: requireEl("btn-sim-unauth", HTMLButtonElement),
  btnSimUpstreamDirect: requireEl("btn-sim-upstream-direct", HTMLButtonElement),
  btnTryMintInfer: requireEl("btn-try-mint-infer", HTMLButtonElement),
  btnTryExhaust: requireEl("btn-try-exhaust", HTMLButtonElement),
  btnTryAttacks: requireEl("btn-try-attacks", HTMLButtonElement),
  btnTryFalsify: requireEl("btn-try-falsify", HTMLButtonElement),
  liveTelemetryPill: requireEl("live-telemetry-pill", HTMLElement),
  valSessionId: requireEl("val-session-id", HTMLElement),
  valBoundOrigin: requireEl("val-bound-origin", HTMLElement),
  valTokenId: requireEl("val-token-id", HTMLElement),
  valTtlRemaining: requireEl("val-ttl-remaining", HTMLElement),
  valQuotaRatio: requireEl("val-quota-ratio", HTMLElement),
  quotaProgress: requireEl("quota-progress", HTMLProgressElement),
  lastHttpPill: requireEl("last-http-pill", HTMLElement),
  downstreamOutput: requireEl("downstream-output", HTMLElement),
  auditCount: requireEl("audit-count", HTMLElement),
  auditTbody: requireEl("audit-tbody", HTMLElement),
  wireLogCode: requireEl("wire-log-code", HTMLElement),
  tokenDecodedCode: requireEl("token-decoded-code", HTMLElement),
};

const utf8Encoder = new TextEncoder();

/**
 * @param {string} className
 * @param {string} text
 * @returns {HTMLSpanElement}
 */
function createSpan(className, text) {
  const span = document.createElement("span");
  if (className) {
    span.className = className;
  }
  span.textContent = text;
  return span;
}

/**
 * @param {string} message
 */
function setStatusText(message) {
  els.runStatus.textContent = message;
}

/**
 * @param {string} segment
 * @returns {Record<string, unknown>}
 */
function decodeBase64UrlJson(segment) {
  const padLen = (4 - (segment.length % 4)) % 4;
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  const text = new TextDecoder("utf-8").decode(bytes);
  return /** @type {Record<string, unknown>} */ (JSON.parse(text));
}

/**
 * @param {string} token
 * @returns {string}
 */
function flipOneSignatureChar(token) {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[2].length < 8) {
    return `${token}X`;
  }
  const sig = parts[2];
  const idx = 6;
  const replacement = sig[idx] === "A" ? "B" : "A";
  const tamperedSig = sig.slice(0, idx) + replacement + sig.slice(idx + 1);
  return `${parts[0]}.${parts[1]}.${tamperedSig}`;
}

/**
 * @param {Uint8Array} bytes
 * @returns {number}
 */
function countLeadingZeroBits(bytes) {
  let bits = 0;
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i];
    if (byte === 0) {
      bits += 8;
      continue;
    }
    for (let mask = 0x80; mask > 0; mask >>= 1) {
      if ((byte & mask) === 0) {
        bits += 1;
      } else {
        return bits;
      }
    }
  }
  return bits;
}

/**
 * @param {string} nonce
 * @param {number} difficultyBits
 * @returns {Promise<{ solution: string, attempts: number, elapsedMs: number, leadingZeroBits: number }>}
 */
async function solvePowInBrowser(nonce, difficultyBits) {
  const started = performance.now();
  for (let i = 0; i < 400_000; i++) {
    const solution = i.toString(36);
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", utf8Encoder.encode(`${nonce}:${solution}`)),
    );
    const zeroBits = countLeadingZeroBits(digest);
    if (zeroBits >= difficultyBits) {
      return {
        solution,
        attempts: i + 1,
        elapsedMs: Math.round(performance.now() - started),
        leadingZeroBits: zeroBits,
      };
    }
  }
  throw new Error(`Browser PoW solver exceeded iteration cap for ${difficultyBits} bits`);
}

/**
 * @param {RateLimitStatus | null | undefined} rateLimit
 */
function renderRateLimitStatus(rateLimit) {
  if (!rateLimit) {
    return;
  }
  state.rateLimit = rateLimit;
  state.powRequired = Boolean(rateLimit.powRequired);
  els.togglePowGate.checked = state.powRequired;
  const powLabel = state.powRequired ? "PoW ON" : "PoW OFF";
  els.valMintBudget.textContent = `Mint window: ${rateLimit.mintCount}/${rateLimit.maxMints} (${rateLimit.windowSec}s) · ${powLabel}`;
}

function updateTtlDisplay() {
  if (!state.expiresAt) {
    els.valTtlRemaining.textContent = "—";
    return;
  }
  const remaining = state.expiresAt - Math.floor(Date.now() / 1000);
  if (remaining <= 0) {
    els.valTtlRemaining.textContent = "expired (0s)";
  } else {
    els.valTtlRemaining.textContent = `${remaining}s remaining`;
  }
}

function ensureTtlTimer() {
  if (state.ttlTimerId !== null) {
    window.clearInterval(state.ttlTimerId);
  }
  updateTtlDisplay();
  state.ttlTimerId = window.setInterval(updateTtlDisplay, 1000);
}

function updateSessionUi() {
  const hasSession = Boolean(state.sessionId && state.token);
  els.btnRefreshLedger.disabled = !hasSession;
  els.btnRunInfer.disabled = !hasSession;
  els.btnSimTamper.disabled = !hasSession;

  els.valSessionId.textContent = state.sessionId ?? "—";
  els.valBoundOrigin.textContent = state.payload?.org ?? "—";
  els.valTokenId.textContent = state.payload?.jti ?? "—";
  updateTtlDisplay();

  const max = Math.max(1, state.maxCalls || 1);
  const used = Math.max(0, state.usedCalls || 0);
  els.quotaProgress.max = max;
  els.quotaProgress.value = Math.min(used, max);
  els.valQuotaRatio.textContent = `${used} / ${state.maxCalls} calls`;

  renderDecodedToken();
}

/**
 * @param {Node} container
 * @param {string} source
 * @param {"auto" | "js" | "json" | "sql" | "wire" | "plain"} lang
 */
function appendTokens(container, source, lang) {
  for (const token of tokenizeCode(source, lang)) {
    if (token.type === "plain") {
      container.appendChild(document.createTextNode(token.value));
    } else {
      container.appendChild(createSpan(`hl-${token.type}`, token.value));
    }
  }
}

function renderDecodedToken() {
  if (!state.token) {
    highlightElement(els.tokenDecodedCode, "// No active session token minted yet.", "wire");
    return;
  }

  const parts = state.token.split(".");
  const frag = document.createDocumentFragment();

  try {
    const header = decodeBase64UrlJson(parts[0]);
    const payload = decodeBase64UrlJson(parts[1]);

    frag.appendChild(
      createSpan("hl-cm", "// Compact JWS segments (held in memory only, zero localStorage)\n"),
    );
    frag.appendChild(createSpan("hl-key", parts[0]));
    frag.appendChild(createSpan("hl-cm", "\n.\n"));
    frag.appendChild(createSpan("hl-str", parts[1]));
    frag.appendChild(createSpan("hl-cm", "\n.\n"));
    frag.appendChild(createSpan("hl-num", parts[2]));
    frag.appendChild(createSpan("hl-cm", "\n\n// Decoded Header\n"));
    appendTokens(frag, JSON.stringify(header, null, 2), "json");
    frag.appendChild(createSpan("hl-cm", "\n\n// Decoded Claims\n"));
    appendTokens(frag, JSON.stringify(payload, null, 2), "json");
    frag.appendChild(
      createSpan(
        "hl-cm",
        "\n\n// Signature Note\n// Verified inside QuotaLedger DO via SubtleCrypto HMAC-SHA256 BEFORE JSON decode.",
      ),
    );
  } catch (err) {
    frag.appendChild(createSpan("hl-deny", `Failed to decode token segments: ${String(err)}`));
  }

  els.tokenDecodedCode.replaceChildren(frag);
  els.tokenDecodedCode.dataset.highlighted = "true";
}

/**
 * @param {AuditEntry[] | undefined} auditLog
 */
function renderAuditLog(auditLog) {
  const entries = Array.isArray(auditLog) ? auditLog : [];
  els.auditCount.textContent = `${entries.length} event${entries.length === 1 ? "" : "s"}`;

  if (entries.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.className = "empty-cell";
    td.textContent = "No Durable Object ledger events recorded yet.";
    tr.appendChild(td);
    els.auditTbody.replaceChildren(tr);
    return;
  }

  const rows = entries.map((entry) => {
    const tr = document.createElement("tr");

    const seqTd = document.createElement("td");
    seqTd.textContent = String(entry.seq);

    const statusTd = document.createElement("td");
    statusTd.className = entry.statusCode >= 400 ? "status-cell-err" : "status-cell-ok";
    statusTd.textContent = String(entry.statusCode);

    const codeTd = document.createElement("td");
    const codeEl = document.createElement("code");
    codeEl.textContent = entry.code;
    codeTd.appendChild(codeEl);

    const detailTd = document.createElement("td");
    detailTd.textContent = entry.detail;

    tr.append(seqTd, statusTd, codeTd, detailTd);
    return tr;
  });

  els.auditTbody.replaceChildren(...rows);
}

/**
 * @param {number} status
 * @param {string} codeLabel
 */
function renderHttpPill(status, codeLabel) {
  els.lastHttpPill.textContent = `HTTP ${status} · ${codeLabel}`;
  if (status >= 200 && status < 300) {
    els.lastHttpPill.className = "http-pill http-ok";
  } else if (status === 429) {
    els.lastHttpPill.className = "http-pill http-warn";
  } else {
    els.lastHttpPill.className = "http-pill http-err";
  }
}

/**
 * @param {number} status
 * @param {Record<string, any>} payload
 */
function renderDownstreamOutput(status, payload) {
  /** @type {Node[]} */
  const children = [];

  if (status >= 200 && status < 300 && payload.analysis) {
    const title = document.createElement("p");
    title.className = "output-title is-ok";
    title.textContent = `HTTP ${status} OK · digest=${payload.analysis.inputDigest} · mode=${payload.analysis.mode} · tokens=${payload.analysis.metrics.estimatedTokens}`;

    const summary = document.createElement("p");
    summary.className = "output-summary";
    summary.textContent = payload.analysis.summary;

    children.push(title, summary);

    if (payload.upstreamHop) {
      const trace = document.createElement("div");
      trace.className = "upstream-trace";

      const clientHop = document.createElement("div");
      clientHop.className = "hop-box";
      const clientLabel = document.createElement("span");
      clientLabel.className = "hop-label";
      clientLabel.textContent = "Browser → Edge Proxy";
      const clientDetail = document.createElement("div");
      clientDetail.textContent = `Auth: Bearer KBP+JWT (TTL ${state.payload ? state.payload.exp - state.payload.iat : 0}s) · X-Upstream-Secret: absent`;
      clientHop.append(clientLabel, clientDetail);

      const upstreamHop = document.createElement("div");
      upstreamHop.className = "hop-box hop-box-upstream";
      const upLabel = document.createElement("span");
      upLabel.className = "hop-label";
      upLabel.textContent = "Edge Proxy → Protected Upstream";
      const upDetail = document.createElement("div");
      upDetail.textContent = `Injected: ${payload.upstreamHop.injectedHeader} (sha256:${payload.upstreamHop.secretSha256Prefix}…) · verified=${String(payload.upstreamHop.upstreamVerified)} · exposedToBrowser=${String(payload.upstreamHop.exposedToBrowser)}`;
      upstreamHop.append(upLabel, upDetail);

      trace.append(clientHop, upstreamHop);
      children.push(trace);
    }

    const signals = document.createElement("ul");
    signals.className = "signal-list";
    for (const sig of payload.analysis.detectedSignals) {
      const li = document.createElement("li");
      li.className = "signal-chip";
      li.textContent = sig;
      signals.appendChild(li);
    }

    const recs = document.createElement("ul");
    recs.className = "rec-list";
    for (const rec of payload.analysis.recommendations) {
      const li = document.createElement("li");
      li.textContent = rec;
      recs.appendChild(li);
    }

    children.push(signals, recs);
  } else if (status >= 200 && status < 300 && payload.sessionId) {
    const title = document.createElement("p");
    title.className = "output-title is-ok";
    title.textContent = `HTTP ${status} OK · Session Ready (${payload.sessionId})`;

    const summary = document.createElement("p");
    summary.className = "output-summary";
    const powNote = payload.powVerified
      ? ` PoW verified (${payload.powLeadingZeroBits} leading zero bits).`
      : "";
    summary.textContent = `Minted ${payload.maxCalls}-call capability token bound to ${payload.payload?.org ?? payload.allowedOrigin}. Remaining quota: ${payload.remainingCalls}/${payload.maxCalls}.${powNote}`;

    children.push(title, summary);
  } else {
    const title = document.createElement("p");
    title.className = "output-title is-err";
    title.textContent = `HTTP ${status} REJECTED · ${payload.error ?? "request_failed"}`;

    const summary = document.createElement("p");
    summary.className = "output-summary";
    summary.textContent = payload.reason ?? "Request rejected at edge enforcement boundary.";

    children.push(title, summary);
  }

  els.downstreamOutput.replaceChildren(...children);
}

/**
 * @param {WireEntry} entry
 */
function appendWireEntry(entry) {
  state.wireEntries.unshift(entry);
  if (state.wireEntries.length > 10) {
    state.wireEntries.length = 10;
  }

  const frag = document.createDocumentFragment();
  state.wireEntries.forEach((item, idx) => {
    if (idx > 0) {
      frag.appendChild(
        createSpan("hl-cm", "\n────────────────────────────────────────────────────────────────────\n\n"),
      );
    }

    frag.appendChild(createSpan("hl-cm", `[${item.timestamp}] `));
    frag.appendChild(createSpan("hl-kw", item.method));
    frag.appendChild(document.createTextNode(" "));
    frag.appendChild(createSpan("hl-str", `${item.path}\n`));
    for (const [hdrKey, hdrVal] of Object.entries(item.requestHeaders)) {
      frag.appendChild(createSpan("hl-cm", "> "));
      frag.appendChild(createSpan("hl-hdr", `${hdrKey}:`));
      frag.appendChild(document.createTextNode(" "));
      appendTokens(frag, `${hdrVal}\n`, "wire");
    }
    if (item.requestBody !== null) {
      frag.appendChild(createSpan("hl-cm", "> "));
      frag.appendChild(createSpan("hl-hdr", "Body:"));
      frag.appendChild(document.createTextNode(" "));
      appendTokens(frag, JSON.stringify(item.requestBody), "json");
      frag.appendChild(document.createTextNode("\n"));
    }

    const statusClass = item.status >= 400 ? "hl-deny" : "hl-ok";
    frag.appendChild(createSpan("hl-cm", "< "));
    frag.appendChild(createSpan("hl-kw", "HTTP/1.1 "));
    frag.appendChild(createSpan(statusClass, `${item.status}\n`));
    for (const [resHdrKey, resHdrVal] of Object.entries(item.responseHeaders)) {
      if (resHdrVal) {
        frag.appendChild(createSpan("hl-cm", "< "));
        frag.appendChild(createSpan("hl-hdr", `${resHdrKey}:`));
        frag.appendChild(document.createTextNode(` ${resHdrVal}\n`));
      }
    }
    appendTokens(frag, JSON.stringify(item.responseBody, null, 2), "json");
    frag.appendChild(document.createTextNode("\n"));
  });

  els.wireLogCode.replaceChildren(frag);
  els.wireLogCode.dataset.highlighted = "true";
}

/**
 * @param {string} method
 * @param {string} path
 * @param {Record<string, string>} headers
 * @param {Record<string, unknown> | null} bodyObj
 * @returns {Promise<{ status: number, data: Record<string, any> }>}
 */
async function apiExchange(method, path, headers, bodyObj) {
  /** @type {Record<string, string>} */
  const reqHeaders = { ...headers };
  /** @type {RequestInit} */
  const fetchInit = {
    method,
    headers: reqHeaders,
  };
  if (bodyObj !== null) {
    reqHeaders["Content-Type"] = "application/json";
    fetchInit.body = JSON.stringify(bodyObj);
  }

  const response = await fetch(path, fetchInit);
  const rawText = await response.text();
  /** @type {Record<string, any>} */
  let responseBody;
  try {
    responseBody = rawText.length > 0 ? JSON.parse(rawText) : {};
  } catch {
    responseBody = {
      ok: false,
      error: "non_json_response",
      reason: rawText.slice(0, 240) || `HTTP ${response.status} non-JSON response`,
    };
  }

  /** @type {Record<string, string>} */
  const loggedHeaders = method === "GET" ? { ...reqHeaders } : { Origin: window.location.origin, ...reqHeaders };
  if (loggedHeaders.Authorization && loggedHeaders.Authorization.length > 64) {
    const tokenPart = loggedHeaders.Authorization;
    loggedHeaders.Authorization = `${tokenPart.slice(0, 46)}…${tokenPart.slice(-16)}`;
  }

  appendWireEntry({
    timestamp: new Date().toISOString(),
    method,
    path,
    requestHeaders: loggedHeaders,
    requestBody: bodyObj,
    status: response.status,
    responseHeaders: {
      "Cache-Control": response.headers.get("Cache-Control"),
      "Retry-After": response.headers.get("Retry-After"),
      "X-Content-Type-Options": response.headers.get("X-Content-Type-Options"),
    },
    responseBody,
  });

  if (responseBody && typeof responseBody.rateLimit === "object") {
    renderRateLimitStatus(responseBody.rateLimit);
  }

  return { status: response.status, data: responseBody };
}

/**
 * @param {{
 *   maxCalls: number,
 *   ttlSec: number,
 *   bindOrigin?: string,
 *   updateActiveSession?: boolean,
 *   skipPowSolve?: boolean,
 * }} opts
 */
async function mintSession({
  maxCalls,
  ttlSec,
  bindOrigin,
  updateActiveSession = true,
  skipPowSolve = false,
}) {
  /** @type {Record<string, unknown>} */
  const payload = { maxCalls, ttlSec };
  if (bindOrigin) {
    payload.bindOrigin = bindOrigin;
  }

  if (state.powRequired && !skipPowSolve) {
    const chRes = await apiExchange("POST", "/api/session/challenge", {}, {});
    if (chRes.status !== 200 || !chRes.data.challenge) {
      return chRes;
    }
    const { challengeId, nonce, difficultyBits } = chRes.data.challenge;
    setStatusText(`Solving ${difficultyBits}-bit SHA-256 PoW challenge in browser WebCrypto...`);
    const solved = await solvePowInBrowser(nonce, difficultyBits);
    payload.pow = { challengeId, solution: solved.solution };
    setStatusText(
      `Solved ${difficultyBits}-bit PoW in ${solved.elapsedMs}ms (${solved.attempts} hashes); minting session...`,
    );
  }

  const { status, data } = await apiExchange("POST", "/api/session/mint", {}, payload);

  if (status === 200 && data.ok && updateActiveSession) {
    state.sessionId = data.sessionId;
    state.token = data.token;
    state.payload = data.payload;
    state.maxCalls = data.maxCalls;
    state.usedCalls = data.usedCalls;
    state.expiresAt = data.payload.exp;
    ensureTtlTimer();
    updateSessionUi();
    renderAuditLog(data.auditLog);
    renderHttpPill(200, data.powVerified ? "minted+pow" : "minted");
    renderDownstreamOutput(200, data);
  } else if (status >= 400 && updateActiveSession) {
    renderHttpPill(status, data.error ?? "mint_rejected");
    renderDownstreamOutput(status, data);
  }

  return { status, data };
}

/**
 * @param {{
 *   token: string | null,
 *   prompt: string,
 *   mode: string,
 *   extraHeaders?: Record<string, string>,
 *   updateLedgerState?: boolean,
 * }} opts
 */
async function invokeProxyInfer({
  token,
  prompt,
  mode,
  extraHeaders = {},
  updateLedgerState = true,
}) {
  /** @type {Record<string, string>} */
  const headers = { ...extraHeaders };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const { status, data } = await apiExchange("POST", "/api/proxy/infer", headers, {
    prompt,
    mode,
  });

  if (data.quota && updateLedgerState) {
    state.usedCalls = data.quota.usedCalls;
    state.maxCalls = data.quota.maxCalls;
    updateSessionUi();
  }
  if (Array.isArray(data.auditLog)) {
    renderAuditLog(data.auditLog);
  }

  const codeLabel = data.ok ? "ok" : (data.error ?? "rejected");
  renderHttpPill(status, codeLabel);
  renderDownstreamOutput(status, data);
  return { status, data };
}

async function refreshLedger() {
  if (!state.sessionId || !state.token) {
    return;
  }
  const { status, data } = await apiExchange(
    "GET",
    `/api/session/${encodeURIComponent(state.sessionId)}/ledger`,
    { Authorization: `Bearer ${state.token}` },
    null,
  );
  if (status === 200 && data.ok) {
    state.maxCalls = data.maxCalls;
    state.usedCalls = data.usedCalls;
    state.expiresAt = data.expiresAt;
    updateSessionUi();
    renderAuditLog(data.auditLog);
    renderHttpPill(200, "ledger");
  } else {
    renderHttpPill(status, data.error ?? "ledger_denied");
    renderDownstreamOutput(status, data);
  }
}

async function loadMintPolicy() {
  try {
    const [policyRes, healthRes] = await Promise.all([
      fetch("/api/session/mint-policy"),
      fetch("/api/health"),
    ]);
    const policyData = await policyRes.json();
    const healthData = await healthRes.json();
    if (policyRes.ok && policyData.rateLimit) {
      renderRateLimitStatus(policyData.rateLimit);
    }
    if (healthRes.ok && healthData.ok) {
      const prefix = typeof healthData.upstreamSecretSha256Prefix === "string"
        ? healthData.upstreamSecretSha256Prefix
        : "unconfigured";
      const mintSummary = policyData.rateLimit
        ? `${policyData.rateLimit.mintCount}/${policyData.rateLimit.maxMints} mints`
        : "active";
      els.liveTelemetryPill.textContent = `Worker secret sha256:${prefix}… · ${mintSummary}`;
    }
  } catch {
    els.liveTelemetryPill.textContent = "Telemetry: offline";
  }
}

function getFormInputs() {
  const maxCalls = Number.parseInt(els.inputMaxCalls.value, 10) || 3;
  const ttlSec = Number.parseInt(els.inputTtlSec.value, 10) || 120;
  const mode = els.selectMode.value || "risk-audit";
  const prompt = els.inputPrompt.value.trim() || "Inspect keyless browser proxy boundary.";
  return { maxCalls, ttlSec, mode, prompt };
}

/**
 * @param {boolean} busy
 */
function setControlsBusy(busy) {
  const buttons = [
    els.btnMintCustom,
    els.btnRefreshLedger,
    els.btnRunInfer,
    els.btnSimTamper,
    els.btnSimOrigin,
    els.btnSimUnauth,
    els.btnSimUpstreamDirect,
    els.btnTryMintInfer,
    els.btnTryExhaust,
    els.btnTryAttacks,
    els.btnTryFalsify,
  ];
  els.togglePowGate.disabled = busy;
  for (const btn of buttons) {
    if (busy) {
      btn.setAttribute("data-was-disabled", btn.disabled ? "1" : "0");
      btn.disabled = true;
    } else {
      const wasDisabled = btn.getAttribute("data-was-disabled") === "1";
      btn.removeAttribute("data-was-disabled");
      btn.disabled = wasDisabled;
    }
  }
  if (!busy) {
    updateSessionUi();
  }
}

/**
 * @param {string} statusMessage
 * @param {() => Promise<void>} fn
 */
async function runWithBusy(statusMessage, fn) {
  setControlsBusy(true);
  setStatusText(statusMessage);
  try {
    await fn();
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    setStatusText(`Request error: ${message}`);
  } finally {
    setControlsBusy(false);
  }
}

els.togglePowGate.addEventListener("change", () => {
  const desired = els.togglePowGate.checked;
  void runWithBusy(
    desired
      ? "Enabling 14-bit SHA-256 PoW gate in MintRateLimiter DO..."
      : "Disabling PoW gate in MintRateLimiter DO...",
    async () => {
      const res = await apiExchange("POST", "/api/session/mint-policy", {}, { powRequired: desired });
      if (res.status === 200 && res.data.rateLimit) {
        renderRateLimitStatus(res.data.rateLimit);
        setStatusText(
          desired
            ? "PoW gate enabled: /api/session/mint now requires a single-use 14-bit SHA-256 proof."
            : "PoW gate disabled: /api/session/mint uses Origin allowlist + global rate window.",
        );
      } else {
        els.togglePowGate.checked = !desired;
        setStatusText(`Failed to update PoW policy (HTTP ${res.status}).`);
      }
    },
  );
});

els.mintForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const { maxCalls, ttlSec } = getFormInputs();
  void runWithBusy("Minting session token in QuotaLedger Durable Object...", async () => {
    const res = await mintSession({ maxCalls, ttlSec });
    if (res.status === 200 && res.data.sessionId) {
      setStatusText(`Minted ${res.data.maxCalls}-call session (${res.data.sessionId.slice(0, 8)}…).`);
    } else {
      setStatusText(`Mint failed with HTTP ${res.status}: ${res.data.error ?? "error"}`);
    }
  });
});

els.btnRefreshLedger.addEventListener("click", () => {
  void runWithBusy("Fetching SQLite ledger state from QuotaLedger DO...", async () => {
    await refreshLedger();
    setStatusText(`Ledger refreshed: ${state.usedCalls}/${state.maxCalls} calls consumed.`);
  });
});

els.inferForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!state.token) {
    return;
  }
  const { prompt, mode } = getFormInputs();
  void runWithBusy("Executing authenticated /api/proxy/infer call...", async () => {
    const res = await invokeProxyInfer({ token: state.token, prompt, mode });
    setStatusText(
      res.status === 200 && res.data.quota
        ? `Proxy call succeeded (HTTP 200; upstream secret verified server-side). Quota ${res.data.quota.usedCalls}/${res.data.quota.maxCalls}.`
        : `Proxy call rejected (HTTP ${res.status}: ${res.data.error ?? "error"}).`,
    );
  });
});

els.btnSimTamper.addEventListener("click", () => {
  if (!state.token) {
    return;
  }
  const activeToken = state.token;
  const { prompt, mode } = getFormInputs();
  void runWithBusy("Submitting 1-byte tampered HMAC signature...", async () => {
    const tampered = flipOneSignatureChar(activeToken);
    const res = await invokeProxyInfer({
      token: tampered,
      prompt,
      mode,
      updateLedgerState: false,
    });
    setStatusText(`Tampered token rejected with HTTP ${res.status} (${res.data.error}).`);
  });
});

els.btnSimOrigin.addEventListener("click", () => {
  const { prompt, mode } = getFormInputs();
  void runWithBusy("Minting token bound to https://evil.example and testing /api/proxy/infer...", async () => {
    const minted = await mintSession({
      maxCalls: 2,
      ttlSec: 60,
      bindOrigin: "https://evil.example",
      updateActiveSession: false,
    });
    if (minted.status !== 200 || !minted.data.token) {
      renderHttpPill(minted.status, minted.data.error ?? "mint_rejected");
      renderDownstreamOutput(minted.status, minted.data);
      setStatusText(`Origin demo mint blocked with HTTP ${minted.status} (${minted.data.error ?? "error"}).`);
      return;
    }
    const res = await invokeProxyInfer({
      token: minted.data.token,
      prompt,
      mode,
      updateLedgerState: false,
    });
    setStatusText(`Origin mismatch check triggered HTTP ${res.status} (${res.data.error}).`);
  });
});

els.btnSimUnauth.addEventListener("click", () => {
  const { prompt, mode } = getFormInputs();
  void runWithBusy("Sending unauthenticated /api/proxy/infer without Bearer token...", async () => {
    const res = await invokeProxyInfer({
      token: null,
      prompt,
      mode,
      updateLedgerState: false,
    });
    setStatusText(`Unauthenticated call rejected with HTTP ${res.status} (${res.data.error}).`);
  });
});

els.btnSimUpstreamDirect.addEventListener("click", () => {
  const { prompt, mode } = getFormInputs();
  void runWithBusy("Calling /api/_upstream/infer directly from browser (no Worker secret)...", async () => {
    const res = await apiExchange("POST", "/api/_upstream/infer", {}, { prompt, mode });
    renderHttpPill(res.status, res.data.error ?? "rejected");
    renderDownstreamOutput(res.status, res.data);
    setStatusText(
      `Direct upstream probe blocked with HTTP ${res.status} (${res.data.error ?? "rejected"}).`,
    );
  });
});

els.btnTryMintInfer.addEventListener("click", () => {
  const { prompt, mode } = getFormInputs();
  els.inputMaxCalls.value = "3";
  els.inputTtlSec.value = "120";
  void runWithBusy("Try 1: Minting 3-call token and executing first proxy call...", async () => {
    const minted = await mintSession({ maxCalls: 3, ttlSec: 120 });
    if (minted.status !== 200 || !state.token) {
      setStatusText(`Mint blocked: HTTP ${minted.status} (${minted.data.error ?? "error"})`);
      return;
    }
    const inferred = await invokeProxyInfer({
      token: state.token,
      prompt,
      mode,
    });
    if (inferred.status === 200 && inferred.data.quota) {
      setStatusText(
        `Try 1 complete: HTTP 200 OK (${inferred.data.quota.usedCalls}/${inferred.data.quota.maxCalls} calls used; X-Upstream-Secret injected server-side).`,
      );
    } else {
      setStatusText(`Try 1 rejected: HTTP ${inferred.status} (${inferred.data.error ?? "error"}).`);
    }
  });
});

els.btnTryExhaust.addEventListener("click", () => {
  const { prompt, mode } = getFormInputs();
  void runWithBusy("Try 2: Exhausting remaining quota to trigger HTTP 429...", async () => {
    const expired = !state.expiresAt || state.expiresAt <= Math.floor(Date.now() / 1000) + 5;
    if (!state.token || expired || state.usedCalls >= state.maxCalls) {
      els.inputMaxCalls.value = "3";
      els.inputTtlSec.value = "120";
      const minted = await mintSession({ maxCalls: 3, ttlSec: 120 });
      if (minted.status !== 200 || !state.token) {
        setStatusText(`Mint blocked: HTTP ${minted.status} (${minted.data.error ?? "error"})`);
        return;
      }
    }

    const remaining = Math.max(0, state.maxCalls - state.usedCalls);
    for (let i = 0; i < remaining; i++) {
      await invokeProxyInfer({ token: state.token, prompt, mode });
    }

    const finalRes = await invokeProxyInfer({ token: state.token, prompt, mode });
    setStatusText(
      `Try 2 complete: Quota exhausted (${state.usedCalls}/${state.maxCalls}); extra call returned HTTP ${finalRes.status} (${finalRes.data.error}).`,
    );
  });
});

els.btnTryAttacks.addEventListener("click", () => {
  const { prompt, mode } = getFormInputs();
  void runWithBusy("Try 3: Running 403 origin mismatch & 401 signature tamper checks...", async () => {
    if (!state.token) {
      const initialMint = await mintSession({ maxCalls: 3, ttlSec: 120 });
      if (initialMint.status !== 200 || !state.token) {
        setStatusText(
          `Try 3 halted: could not mint baseline token (HTTP ${initialMint.status}: ${initialMint.data.error ?? "error"}).`,
        );
        return;
      }
    }

    const evilMint = await mintSession({
      maxCalls: 2,
      ttlSec: 60,
      bindOrigin: "https://evil.example",
      updateActiveSession: false,
    });
    let originLabel = `mint ${evilMint.status}`;
    if (evilMint.status === 200 && evilMint.data.token) {
      const originRes = await invokeProxyInfer({
        token: evilMint.data.token,
        prompt,
        mode,
        updateLedgerState: false,
      });
      originLabel = `HTTP ${originRes.status} (${originRes.data.error ?? "origin_denied"})`;
    }

    const tampered = flipOneSignatureChar(state.token);
    const tamperRes = await invokeProxyInfer({
      token: tampered,
      prompt,
      mode,
      updateLedgerState: false,
    });

    setStatusText(
      `Try 3 complete: Origin mismatch -> ${originLabel}; 1-byte tamper -> HTTP ${tamperRes.status} (${tamperRes.data.error}).`,
    );
  });
});

els.btnTryFalsify.addEventListener("click", () => {
  const { prompt, mode } = getFormInputs();
  void runWithBusy("Try 4: Probing direct upstream block (403) and MintRateLimiter cap (429)...", async () => {
    const directRes = await apiExchange("POST", "/api/_upstream/infer", {}, { prompt, mode });
    let limitRes = null;
    for (let i = 0; i < 8; i++) {
      const probe = await mintSession({
        maxCalls: 1,
        ttlSec: 30,
        updateActiveSession: false,
        skipPowSolve: state.powRequired,
      });
      limitRes = probe;
      if (probe.status !== 200) {
        break;
      }
    }
    if (limitRes) {
      renderHttpPill(limitRes.status, limitRes.data.error ?? "minted");
      renderDownstreamOutput(limitRes.status, limitRes.data);
      setStatusText(
        `Try 4 complete: direct upstream -> HTTP ${directRes.status} (${directRes.data.error}); mint burst -> HTTP ${limitRes.status} (${limitRes.data.error ?? "ok"}).`,
      );
    }
  });
});

for (const codeEl of document.querySelectorAll("pre.blueprint-code code")) {
  if (codeEl instanceof HTMLElement) {
    highlightElement(codeEl, undefined, "js");
  }
}
const contractCode = document.getElementById("contract-code");
if (contractCode instanceof HTMLElement) {
  highlightElement(contractCode, undefined, "sql");
}
highlightElement(els.wireLogCode, undefined, "wire");

updateSessionUi();
void loadMintPolicy();
