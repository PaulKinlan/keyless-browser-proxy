import { highlightElement, tokenizeCode } from "/lib/syntax-highlight.js";

const state = {
  sessionId: null,
  token: null,
  payload: null,
  maxCalls: 0,
  usedCalls: 0,
  expiresAt: 0,
  wireEntries: [],
  ttlTimerId: null,
};

const els = {
  runStatus: document.getElementById("run-status"),
  mintForm: document.getElementById("mint-form"),
  inferForm: document.getElementById("infer-form"),
  inputMaxCalls: document.getElementById("input-max-calls"),
  inputTtlSec: document.getElementById("input-ttl-sec"),
  selectMode: document.getElementById("select-mode"),
  inputPrompt: document.getElementById("input-prompt"),
  btnMintCustom: document.getElementById("btn-mint-custom"),
  btnRefreshLedger: document.getElementById("btn-refresh-ledger"),
  btnRunInfer: document.getElementById("btn-run-infer"),
  btnSimTamper: document.getElementById("btn-sim-tamper"),
  btnSimOrigin: document.getElementById("btn-sim-origin"),
  btnSimUnauth: document.getElementById("btn-sim-unauth"),
  btnTryMintInfer: document.getElementById("btn-try-mint-infer"),
  btnTryExhaust: document.getElementById("btn-try-exhaust"),
  btnTryAttacks: document.getElementById("btn-try-attacks"),
  valSessionId: document.getElementById("val-session-id"),
  valBoundOrigin: document.getElementById("val-bound-origin"),
  valTokenId: document.getElementById("val-token-id"),
  valTtlRemaining: document.getElementById("val-ttl-remaining"),
  valQuotaRatio: document.getElementById("val-quota-ratio"),
  quotaProgress: document.getElementById("quota-progress"),
  lastHttpPill: document.getElementById("last-http-pill"),
  downstreamOutput: document.getElementById("downstream-output"),
  auditCount: document.getElementById("audit-count"),
  auditTbody: document.getElementById("audit-tbody"),
  wireLogCode: document.getElementById("wire-log-code"),
  tokenDecodedCode: document.getElementById("token-decoded-code"),
};

function createSpan(className, text) {
  const span = document.createElement("span");
  if (className) {
    span.className = className;
  }
  span.textContent = text;
  return span;
}

function setStatusText(message) {
  els.runStatus.textContent = message;
}

function decodeBase64UrlJson(segment) {
  const padLen = (4 - (segment.length % 4)) % 4;
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  const text = new TextDecoder("utf-8").decode(bytes);
  return JSON.parse(text);
}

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
    clearInterval(state.ttlTimerId);
  }
  updateTtlDisplay();
  state.ttlTimerId = setInterval(updateTtlDisplay, 1000);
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
        "\n\n// Signature Note\n// Verified inside QuotaLedger DO via SubtleCrypto HMAC-SHA256 using DO-only hmac_secret.",
      ),
    );
  } catch (err) {
    frag.appendChild(createSpan("hl-deny", `Failed to decode token segments: ${String(err)}`));
  }

  els.tokenDecodedCode.replaceChildren(frag);
  els.tokenDecodedCode.dataset.highlighted = "true";
}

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

function renderDownstreamOutput(status, payload) {
  const children = [];

  if (status >= 200 && status < 300 && payload.analysis) {
    const title = document.createElement("p");
    title.className = "output-title is-ok";
    title.textContent = `HTTP ${status} OK · digest=${payload.analysis.inputDigest} · mode=${payload.analysis.mode} · tokens=${payload.analysis.metrics.estimatedTokens}`;

    const summary = document.createElement("p");
    summary.className = "output-summary";
    summary.textContent = payload.analysis.summary;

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

    children.push(title, summary, signals, recs);
  } else if (status >= 200 && status < 300 && payload.sessionId) {
    const title = document.createElement("p");
    title.className = "output-title is-ok";
    title.textContent = `HTTP ${status} OK · Session Ready (${payload.sessionId})`;

    const summary = document.createElement("p");
    summary.className = "output-summary";
    summary.textContent = `Minted ${payload.maxCalls}-call capability token bound to ${payload.payload?.org ?? payload.allowedOrigin}. Remaining quota: ${payload.remainingCalls}/${payload.maxCalls}.`;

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

async function apiExchange(method, path, headers, bodyObj) {
  const reqHeaders = { ...headers };
  const fetchInit = {
    method,
    headers: reqHeaders,
  };
  if (bodyObj !== null) {
    reqHeaders["Content-Type"] = "application/json";
    fetchInit.body = JSON.stringify(bodyObj);
  }

  const response = await fetch(path, fetchInit);
  const responseBody = await response.json();

  const loggedHeaders = {
    Origin: window.location.origin,
    ...reqHeaders,
  };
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
      "X-Content-Type-Options": response.headers.get("X-Content-Type-Options"),
    },
    responseBody,
  });

  return { status: response.status, data: responseBody };
}

async function mintSession({ maxCalls, ttlSec, bindOrigin, updateActiveSession = true }) {
  const payload = { maxCalls, ttlSec };
  if (bindOrigin) {
    payload.bindOrigin = bindOrigin;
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
    renderHttpPill(200, "minted");
    renderDownstreamOutput(200, data);
  }

  return { status, data };
}

async function invokeProxyInfer({ token, prompt, mode, extraHeaders = {}, updateLedgerState = true }) {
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
  if (!state.sessionId) {
    return;
  }
  const { status, data } = await apiExchange(
    "GET",
    `/api/session/${encodeURIComponent(state.sessionId)}/ledger`,
    {},
    null,
  );
  if (status === 200 && data.ok) {
    state.maxCalls = data.maxCalls;
    state.usedCalls = data.usedCalls;
    state.expiresAt = data.expiresAt;
    updateSessionUi();
    renderAuditLog(data.auditLog);
    renderHttpPill(200, "ledger");
  }
}

function getFormInputs() {
  const maxCalls = Number.parseInt(els.inputMaxCalls.value, 10) || 3;
  const ttlSec = Number.parseInt(els.inputTtlSec.value, 10) || 120;
  const mode = els.selectMode.value || "risk-audit";
  const prompt = els.inputPrompt.value.trim() || "Inspect keyless browser proxy boundary.";
  return { maxCalls, ttlSec, mode, prompt };
}

function setControlsBusy(busy) {
  const buttons = [
    els.btnMintCustom,
    els.btnRefreshLedger,
    els.btnRunInfer,
    els.btnSimTamper,
    els.btnSimOrigin,
    els.btnSimUnauth,
    els.btnTryMintInfer,
    els.btnTryExhaust,
    els.btnTryAttacks,
  ];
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

els.mintForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const { maxCalls, ttlSec } = getFormInputs();
  void runWithBusy("Minting session token in QuotaLedger Durable Object...", async () => {
    const res = await mintSession({ maxCalls, ttlSec });
    if (res.status === 200) {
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
      res.status === 200
        ? `Proxy call succeeded (HTTP 200). Quota ${res.data.quota.usedCalls}/${res.data.quota.maxCalls}.`
        : `Proxy call rejected (HTTP ${res.status}: ${res.data.error}).`,
    );
  });
});

els.btnSimTamper.addEventListener("click", () => {
  if (!state.token) {
    return;
  }
  const { prompt, mode } = getFormInputs();
  void runWithBusy("Submitting 1-byte tampered HMAC signature...", async () => {
    const tampered = flipOneSignatureChar(state.token);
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
      setStatusText(`Origin demo mint failed with HTTP ${minted.status}`);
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

els.btnTryMintInfer.addEventListener("click", () => {
  const { prompt, mode } = getFormInputs();
  els.inputMaxCalls.value = "3";
  els.inputTtlSec.value = "120";
  void runWithBusy("Try 1: Minting 3-call token and executing first proxy call...", async () => {
    const minted = await mintSession({ maxCalls: 3, ttlSec: 120 });
    if (minted.status !== 200) {
      setStatusText(`Mint failed: HTTP ${minted.status}`);
      return;
    }
    const inferred = await invokeProxyInfer({
      token: state.token,
      prompt,
      mode,
    });
    setStatusText(
      `Try 1 complete: HTTP ${inferred.status} OK (${inferred.data.quota.usedCalls}/${inferred.data.quota.maxCalls} calls used).`,
    );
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
      if (minted.status !== 200) {
        setStatusText(`Mint failed: HTTP ${minted.status}`);
        return;
      }
    }

    const remaining = Math.max(0, state.maxCalls - state.usedCalls);
    for (let i = 0; i < remaining; i++) {
      await invokeProxyInfer({ token: state.token, prompt, mode });
    }

    // One additional call past ceiling triggers atomic 429 quota_exceeded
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
      await mintSession({ maxCalls: 3, ttlSec: 120 });
    }

    const evilMint = await mintSession({
      maxCalls: 2,
      ttlSec: 60,
      bindOrigin: "https://evil.example",
      updateActiveSession: false,
    });
    let originStatus = 0;
    if (evilMint.status === 200 && evilMint.data.token) {
      const originRes = await invokeProxyInfer({
        token: evilMint.data.token,
        prompt,
        mode,
        updateLedgerState: false,
      });
      originStatus = originRes.status;
    }

    const tampered = flipOneSignatureChar(state.token);
    const tamperRes = await invokeProxyInfer({
      token: tampered,
      prompt,
      mode,
      updateLedgerState: false,
    });

    setStatusText(
      `Try 3 complete: Origin mismatch -> HTTP ${originStatus} (origin_denied); 1-byte tamper -> HTTP ${tamperRes.status} (${tamperRes.data.error}).`,
    );
  });
});

for (const codeEl of document.querySelectorAll("pre.blueprint-code code")) {
  highlightElement(codeEl, undefined, "js");
}
highlightElement(document.getElementById("contract-code"), undefined, "sql");
highlightElement(els.wireLogCode, undefined, "wire");

updateSessionUi();
