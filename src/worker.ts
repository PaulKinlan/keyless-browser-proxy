import { DurableObject } from "cloudflare:workers";
import {
  HARDENED_MAX_CALLS,
  HARDENED_TTL_SEC,
  MintRateLimiterStore,
  QuotaLedgerStore,
  type AttestationRecord,
  type AuditEntry,
  type AuthorizeConsumeResult,
  type ConsumeGlobalBudgetResult,
  type ConsumeMintSlotResult,
  type DurableStorageAdapter,
  type GlobalBudgetStatus,
  type LedgerResult,
  type MintPolicy,
  type MintPolicyUpdate,
  type MintRateLimitStatus,
  type MintSessionResult,
  type PowChallengeRecord,
  type QuotaSummary,
  type SqlRowValue,
} from "./durable-stores.ts";
import { applyStaticAssetHeaders, resolveRequestOrigin } from "./headers.ts";
import {
  DEFAULT_ALLOWED_ORIGINS,
  DEFAULT_POW_DIFFICULTY_BITS,
  createDpopProof,
  evaluateFetchMetadata,
  executeProtectedUpstreamInference,
  generateDpopKeyPair,
  generateEphemeralSecret,
  isOriginAllowed,
  isValidSessionId,
  normalizeCanonicalOrigin,
  parseUnverifiedTokenPayload,
  sha256HexPrefix,
  verifyDpopProof,
  type AnalysisMode,
  type AttestationMode,
} from "./token-policy.ts";

export type {
  AuditEntry,
  AuthorizeConsumeResult,
  ConsumeMintSlotResult,
  LedgerResult,
  MintPolicy,
  MintRateLimitStatus,
  MintSessionResult,
  PowChallengeRecord,
  QuotaSummary,
};

type ExtendedEnv = Env & {
  UPSTREAM_API_SECRET?: string;
  /** Cloudflare Turnstile secret. When set, POST /api/session/attest verifies a real widget token. */
  TURNSTILE_SECRET_KEY?: string;
};

const GLOBAL_BUDGET_DO_NAME = "global:anonymous-budget";
const TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const BOT_SCORE_THRESHOLD = 30;

/**
 * Isolate-local fallback secret used when UPSTREAM_API_SECRET is not provisioned as a Wrangler secret.
 * Lazily generated inside request handlers (Cloudflare Workers forbids crypto.getRandomValues in global scope)
 * and never exposed in public assets or HTTP responses.
 */
let runtimeUpstreamSecret: string | null = null;

function getUpstreamSecret(env: Env): string {
  const configured = (env as ExtendedEnv).UPSTREAM_API_SECRET;
  if (typeof configured === "string" && configured.length >= 16) {
    return configured;
  }
  if (runtimeUpstreamSecret === null) {
    runtimeUpstreamSecret = `kbp_upstream_${generateEphemeralSecret()}`;
  }
  return runtimeUpstreamSecret;
}

function getTurnstileSecret(env: Env): string | null {
  const configured = (env as ExtendedEnv).TURNSTILE_SECRET_KEY;
  return typeof configured === "string" && configured.length > 0 ? configured : null;
}

function createStorageAdapter(ctx: DurableObjectState): DurableStorageAdapter {
  return {
    sqlExec<T extends Record<string, SqlRowValue> = Record<string, SqlRowValue>>(
      query: string,
      ...bindings: unknown[]
    ): T[] {
      return ctx.storage.sql.exec<T>(query, ...bindings).toArray();
    },
    async setAlarm(scheduledTimeMs: number): Promise<void> {
      await ctx.storage.setAlarm(scheduledTimeMs);
    },
    async deleteAll(): Promise<void> {
      await ctx.storage.deleteAll();
    },
  };
}

export class QuotaLedger extends DurableObject<Env> {
  private readonly store: QuotaLedgerStore;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.store = new QuotaLedgerStore(createStorageAdapter(ctx));
    ctx.blockConcurrencyWhile(async () => {
      this.store.ensureSchema();
    });
  }

  async initSession(input: {
    sessionId: string;
    tokenOrigin: string;
    requestOrigin: string;
    maxCalls: number;
    ttlSec: number;
    dpopJkt?: string | null;
    dpopMintJti?: string | null;
    serverCapped?: boolean;
  }): Promise<MintSessionResult> {
    return this.store.initSession(input);
  }

  async authorizeAndConsume(input: {
    token: string;
    requestOrigin: string;
    mode: AnalysisMode;
    nowSec?: number;
    dpopProof?: string | null;
    requestMethod?: string;
    requestUrl?: string;
  }): Promise<AuthorizeConsumeResult> {
    return this.store.authorizeAndConsume(input);
  }

  async getLedger(): Promise<LedgerResult> {
    return this.store.getLedger();
  }

  async getAuthorizedLedger(input: {
    token: string;
    expectedOrigin?: string;
    nowSec?: number;
  }) {
    return this.store.getAuthorizedLedger(input);
  }

  override async alarm(): Promise<void> {
    const result = await this.store.handleAlarm();
    console.log(JSON.stringify({ event: "quota_ledger_alarm", ...result }));
  }
}

export class MintRateLimiter extends DurableObject<Env> {
  private readonly store: MintRateLimiterStore;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.store = new MintRateLimiterStore(createStorageAdapter(ctx));
    ctx.blockConcurrencyWhile(async () => {
      this.store.ensureSchema();
    });
  }

  async getStatus(): Promise<MintRateLimitStatus> {
    return this.store.getStatus();
  }

  async getPolicy(): Promise<MintPolicy> {
    return this.store.getPolicy();
  }

  async setPolicy(update: MintPolicyUpdate): Promise<{ policy: MintPolicy; rateLimit: MintRateLimitStatus }> {
    return this.store.setPolicy(update);
  }

  async setPowRequired(required: boolean): Promise<MintRateLimitStatus> {
    return this.store.setPowRequired(required);
  }

  async issueChallenge(difficultyBits?: number): Promise<PowChallengeRecord> {
    return this.store.issueChallenge(difficultyBits ?? DEFAULT_POW_DIFFICULTY_BITS);
  }

  async issueAttestation(input: { origin: string; mode: AttestationMode }): Promise<AttestationRecord> {
    return this.store.issueAttestation(input);
  }

  async consumeMintSlot(input?: {
    pow?: { challengeId?: unknown; solution?: unknown } | null;
    forcePowCheck?: boolean;
    attestationToken?: unknown;
    requestOrigin?: string;
  }): Promise<ConsumeMintSlotResult> {
    return this.store.consumeMintSlot(input);
  }

  async consumeGlobalBudget(): Promise<ConsumeGlobalBudgetResult> {
    return this.store.consumeGlobalBudget();
  }

  async getGlobalBudget(): Promise<GlobalBudgetStatus> {
    return this.store.getGlobalBudget();
  }

  override async alarm(): Promise<void> {
    const result = await this.store.handleAlarm();
    console.log(JSON.stringify({ event: "mint_rate_limiter_alarm", ...result }));
  }
}

function getLedgerStub(env: Env, sessionId: string): DurableObjectStub<QuotaLedger> {
  return env.QUOTA_LEDGER.get(env.QUOTA_LEDGER.idFromName(sessionId));
}

function getClientIp(request: Request): string {
  return (
    request.headers.get("CF-Connecting-IP")?.trim() ||
    request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
    "local"
  );
}

function getMintLimiterStub(
  env: Env,
  request: Request,
  origin: string,
): DurableObjectStub<MintRateLimiter> {
  const bucketKey = `${origin}|${getClientIp(request)}`;
  return env.MINT_RATE_LIMITER.get(env.MINT_RATE_LIMITER.idFromName(bucketKey));
}

/** One MintRateLimiter instance shared by every Origin+IP bucket: the anonymous spend circuit breaker. */
function getGlobalBudgetStub(env: Env): DurableObjectStub<MintRateLimiter> {
  return env.MINT_RATE_LIMITER.get(env.MINT_RATE_LIMITER.idFromName(GLOBAL_BUDGET_DO_NAME));
}

function applyApiHeaders(
  response: Response,
  request: Request,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers(response.headers);
  headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Vary", "Origin");

  const originHeader = request.headers.get("Origin");
  if (originHeader && isOriginAllowed(originHeader.trim())) {
    headers.set("Access-Control-Allow-Origin", originHeader.trim());
  }

  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function jsonResponse(
  data: unknown,
  status: number,
  request: Request,
  extraHeaders?: Record<string, string>,
): Response {
  return applyApiHeaders(Response.json(data, { status }), request, extraHeaders);
}

/** RFC 9449 §7.1: DPoP failures advertise the scheme and supported algorithms. */
function dpopChallengeHeaders(error: string): Record<string, string> {
  const rfcError = error === "dpop_required" ? "invalid_token" : "invalid_dpop_proof";
  return { "WWW-Authenticate": `DPoP error="${rfcError}", algs="ES256"` };
}

async function readOptionalJsonBody(
  request: Request,
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; reason: string }> {
  const contentLength = request.headers.get("Content-Length");
  if (contentLength !== null && Number(contentLength) > 16_384) {
    return { ok: false, reason: "Request body exceeds 16 KB limit" };
  }
  const raw = await request.text();
  if (raw.trim().length === 0) {
    return { ok: true, data: {} };
  }
  if (raw.length > 16_384) {
    return { ok: false, reason: "Request body exceeds 16 KB limit" };
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, reason: "JSON body must be an object" };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch {
    return { ok: false, reason: "Malformed JSON request body" };
  }
}

function clampInt(value: unknown, fallback: number, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return fallback;
  }
  const rounded = Math.trunc(value);
  return Math.max(min, Math.min(max, rounded));
}

function parseAnalysisMode(value: unknown): AnalysisMode {
  if (value === "edge-architecture" || value === "token-summary" || value === "risk-audit") {
    return value;
  }
  return "risk-audit";
}

/** Accepts `Authorization: Bearer <t>` and the RFC 9449 `Authorization: DPoP <t>` scheme. */
function readAccessToken(request: Request): string | null {
  const authHeader = request.headers.get("Authorization");
  if (!authHeader) {
    return null;
  }
  const match = authHeader.match(/^(Bearer|DPoP)\s+(.+)$/i);
  if (!match) {
    return null;
  }
  const token = match[2].trim();
  return token.length > 0 ? token : null;
}

interface EdgeBotSignals {
  available: boolean;
  score: number | null;
  ja4: string | null;
  verifiedBot: boolean | null;
}

/**
 * Reads Cloudflare Bot Management signals when the zone has them enabled. `request.cf.botManagement.score`
 * (1 = automated, 99 = human) and the JA4 TLS ClientHello fingerprint are computed at the edge before
 * any JavaScript runs, so a stock libcurl/OpenSSL handshake can be scored as automation even when every
 * HTTP header (Origin, Sec-Fetch-*, User-Agent) is forged. On zones without Bot Management these fields
 * are absent and the gate reports `available: false` instead of failing open silently.
 */
function readEdgeBotSignals(request: Request): EdgeBotSignals {
  const cf = (request as Request & { cf?: unknown }).cf as Record<string, unknown> | undefined;
  const bm =
    cf && typeof cf.botManagement === "object" && cf.botManagement !== null
      ? (cf.botManagement as Record<string, unknown>)
      : null;
  if (!bm) {
    return { available: false, score: null, ja4: null, verifiedBot: null };
  }
  return {
    available: typeof bm.score === "number",
    score: typeof bm.score === "number" ? bm.score : null,
    ja4: typeof bm.ja4 === "string" ? bm.ja4 : null,
    verifiedBot: typeof bm.verifiedBot === "boolean" ? bm.verifiedBot : null,
  };
}

function readFetchMetadata(request: Request, requestOrigin: string | null, serviceOrigin: string) {
  return evaluateFetchMetadata({
    secFetchSite: request.headers.get("Sec-Fetch-Site"),
    secFetchMode: request.headers.get("Sec-Fetch-Mode"),
    requestOrigin,
    serviceOrigin,
  });
}

function originDenied(request: Request, requestOrigin: string | null, action: string): Response {
  return jsonResponse(
    {
      ok: false,
      error: "origin_denied",
      reason: `Request origin "${requestOrigin ?? ""}" is not allowed to ${action}`,
      origin: requestOrigin,
    },
    403,
    request,
  );
}

function parsePolicyUpdate(data: Record<string, unknown>): MintPolicyUpdate {
  const update: MintPolicyUpdate = {};
  const keys: Array<keyof MintPolicy> = [
    "powRequired",
    "adaptivePow",
    "hardenedCaps",
    "dpopRequired",
    "requireAttestation",
    "requireFetchMetadata",
  ];
  for (const key of keys) {
    if (typeof data[key] === "boolean") {
      update[key] = data[key] as boolean;
    }
  }
  return update;
}

async function handleMint(request: Request, env: Env, url: URL): Promise<Response> {
  const requestOrigin = resolveRequestOrigin(request);
  if (!isOriginAllowed(requestOrigin)) {
    return originDenied(request, requestOrigin, "mint session tokens");
  }
  const origin = requestOrigin as string;

  const parsedBody = await readOptionalJsonBody(request);
  if (!parsedBody.ok) {
    return jsonResponse({ ok: false, error: "invalid_request", reason: parsedBody.reason }, 400, request);
  }
  const body = parsedBody.data;

  const limiter = getMintLimiterStub(env, request, origin);
  const policy = await limiter.getPolicy();

  // Layer C (defense in depth): Fetch Metadata. Browsers always send Sec-Fetch-*; curl only if told to.
  if (policy.requireFetchMetadata) {
    const fm = readFetchMetadata(request, origin, url.origin);
    if (!fm.ok) {
      return jsonResponse(
        {
          ok: false,
          error: "fetch_metadata_denied",
          reason: fm.reason,
          defenseInDepthOnly: true,
          note: 'curl -H "Sec-Fetch-Site: same-origin" -H "Sec-Fetch-Mode: cors" passes this check; pair it with attestation and DPoP.',
        },
        403,
        request,
      );
    }
  }

  // Layer C: edge bot score / JA4 (only present on zones with Bot Management).
  if (policy.requireAttestation) {
    const bot = readEdgeBotSignals(request);
    if (bot.available && bot.score !== null && bot.score < BOT_SCORE_THRESHOLD && bot.verifiedBot !== true) {
      return jsonResponse(
        {
          ok: false,
          error: "bot_score_low",
          reason: `Cloudflare bot score ${bot.score} < ${BOT_SCORE_THRESHOLD} (JA4 ${bot.ja4 ?? "n/a"})`,
        },
        403,
        request,
      );
    }
  }

  // Layer B: RFC 9449 DPoP at mint binds the session to the caller's P-256 public key (cnf.jkt).
  const dpopHeader = request.headers.get("DPoP");
  let dpopJkt: string | null = null;
  let dpopMintJti: string | null = null;
  if (policy.dpopRequired || dpopHeader) {
    if (!dpopHeader) {
      return jsonResponse(
        {
          ok: false,
          error: "dpop_required",
          reason:
            "DPoP policy is enabled: POST /api/session/mint needs a DPoP proof (ES256, typ dpop+jwt) signed by a P-256 key the caller holds.",
        },
        401,
        request,
        dpopChallengeHeaders("dpop_required"),
      );
    }
    const proof = await verifyDpopProof({ proofJwt: dpopHeader, expectedMethod: "POST", expectedUrl: request.url });
    if (!proof.ok) {
      return jsonResponse({ ok: false, error: proof.code, reason: proof.reason }, 401, request, dpopChallengeHeaders(proof.code));
    }
    dpopJkt = proof.jkt;
    dpopMintJti = proof.jti;
  }

  // Layer A: server-enforced anonymous caps ignore permissive client values.
  const requestedMaxCalls = clampInt(body.maxCalls, 3, 1, 25);
  const requestedTtlSec = clampInt(body.ttlSec, 120, 5, 600);
  const serverCapped = policy.hardenedCaps;
  const maxCalls = serverCapped ? Math.min(requestedMaxCalls, HARDENED_MAX_CALLS) : requestedMaxCalls;
  const ttlSec = serverCapped ? Math.min(requestedTtlSec, HARDENED_TTL_SEC) : requestedTtlSec;

  let tokenOrigin = origin;
  if (body.bindOrigin !== undefined && body.bindOrigin !== "") {
    const normalizedBind = normalizeCanonicalOrigin(
      typeof body.bindOrigin === "string" ? body.bindOrigin.trim() : null,
    );
    if (!normalizedBind) {
      return jsonResponse(
        { ok: false, error: "invalid_request", reason: "bindOrigin must be a canonical http:// or https:// origin" },
        400,
        request,
      );
    }
    tokenOrigin = normalizedBind;
  }

  const powPayload =
    body.pow && typeof body.pow === "object" ? (body.pow as { challengeId?: unknown; solution?: unknown }) : null;

  // Per-bucket gate: single-use attestation redemption, (adaptive) PoW, and the 6/60s window.
  const gateResult = await limiter.consumeMintSlot({
    pow: powPayload,
    forcePowCheck: body.requirePow === true,
    attestationToken: body.attestation,
    requestOrigin: origin,
  });
  if (!gateResult.ok) {
    const extraHeaders =
      gateResult.retryAfterSec !== undefined ? { "Retry-After": String(gateResult.retryAfterSec) } : undefined;
    return jsonResponse({ ...gateResult, policy }, gateResult.status, request, extraHeaders);
  }

  // Layer A: global anonymous spend circuit breaker shared across ALL IPs and origins.
  const budget = await getGlobalBudgetStub(env).consumeGlobalBudget();
  if (!budget.ok) {
    return jsonResponse({ ...budget, policy, rateLimit: gateResult.rateLimit }, 429, request, {
      "Retry-After": String(budget.retryAfterSec),
    });
  }

  const sessionId = crypto.randomUUID();
  const stub = getLedgerStub(env, sessionId);
  const result = await stub.initSession({
    sessionId,
    tokenOrigin,
    requestOrigin: origin,
    maxCalls,
    ttlSec,
    dpopJkt,
    dpopMintJti,
    serverCapped,
  });

  console.log(
    JSON.stringify({
      event: "session_minted",
      sessionId,
      requestOrigin: origin,
      tokenOrigin,
      maxCalls,
      ttlSec,
      serverCapped,
      dpopBound: dpopJkt !== null,
      powVerified: gateResult.powVerified,
      attestationVerified: gateResult.attestationVerified,
      mintCount: gateResult.rateLimit.mintCount,
      globalMintCount: budget.globalBudget.mintCount,
      userAgent: request.headers.get("User-Agent")?.slice(0, 60) ?? null,
    }),
  );

  return jsonResponse(
    {
      ok: true,
      ...result,
      serverCapped,
      requested: { maxCalls: requestedMaxCalls, ttlSec: requestedTtlSec },
      rateLimit: gateResult.rateLimit,
      globalBudget: budget.globalBudget,
      powVerified: gateResult.powVerified,
      powLeadingZeroBits: gateResult.powLeadingZeroBits,
      attestationVerified: gateResult.attestationVerified,
      attestationMode: gateResult.attestationMode,
      policy,
    },
    200,
    request,
  );
}

async function handleAttest(request: Request, env: Env, url: URL): Promise<Response> {
  const requestOrigin = resolveRequestOrigin(request);
  if (!isOriginAllowed(requestOrigin)) {
    return originDenied(request, requestOrigin, "request browser attestations");
  }
  const origin = requestOrigin as string;
  const parsedBody = await readOptionalJsonBody(request);
  if (!parsedBody.ok) {
    return jsonResponse({ ok: false, error: "invalid_request", reason: parsedBody.reason }, 400, request);
  }

  const bot = readEdgeBotSignals(request);
  if (bot.available && bot.score !== null && bot.score < BOT_SCORE_THRESHOLD && bot.verifiedBot !== true) {
    return jsonResponse(
      { ok: false, error: "bot_score_low", reason: `Cloudflare bot score ${bot.score} < ${BOT_SCORE_THRESHOLD}` },
      403,
      request,
    );
  }

  const fm = readFetchMetadata(request, origin, url.origin);
  const turnstileSecret = getTurnstileSecret(env);
  let mode: AttestationMode;

  if (turnstileSecret) {
    // Production path: the page renders the Turnstile widget (challenges.cloudflare.com/turnstile/v0/api.js),
    // which runs browser-environment checks and returns a one-time token. The Worker redeems it with
    // env.TURNSTILE_SECRET_KEY at Siteverify; tokens are single-use and expire after 300s, so a token
    // scraped from one browser cannot be replayed from curl.
    const turnstileToken = parsedBody.data.turnstileToken;
    if (typeof turnstileToken !== "string" || turnstileToken.length === 0 || turnstileToken.length > 2048) {
      return jsonResponse(
        { ok: false, error: "attestation_required", reason: "turnstileToken from the Turnstile widget is required" },
        403,
        request,
      );
    }
    const form = new FormData();
    form.append("secret", turnstileSecret);
    form.append("response", turnstileToken);
    form.append("remoteip", getClientIp(request));
    form.append("idempotency_key", crypto.randomUUID());
    const verifyRes = await fetch(TURNSTILE_SITEVERIFY_URL, { method: "POST", body: form });
    const outcome = (await verifyRes.json()) as { success?: boolean; hostname?: string; "error-codes"?: string[] };
    if (outcome.success !== true) {
      return jsonResponse(
        {
          ok: false,
          error: "attestation_invalid",
          reason: `Turnstile Siteverify rejected the token (${(outcome["error-codes"] ?? []).join(", ") || "unknown"})`,
        },
        403,
        request,
      );
    }
    mode = "turnstile-siteverify";
  } else {
    // Demo path (no TURNSTILE_SECRET_KEY on this Worker): accept the browser-only Fetch Metadata signal.
    // This demonstrates the issue -> redeem contract (single-use, origin-bound, 60s TTL) that Turnstile
    // and Privacy Pass (RFC 9576: attester/issuer/origin roles, unlinkable single-use tokens) provide,
    // but Sec-Fetch-* headers are forgeable from curl, so this mode is NOT a real bot barrier.
    if (!fm.ok) {
      return jsonResponse(
        { ok: false, error: "fetch_metadata_denied", reason: fm.reason, defenseInDepthOnly: true },
        403,
        request,
      );
    }
    mode = "fetch-metadata-demo";
  }

  const limiter = getMintLimiterStub(env, request, origin);
  const attestation = await limiter.issueAttestation({ origin, mode });
  return jsonResponse(
    {
      ok: true,
      attestation,
      signals: {
        secFetchSite: request.headers.get("Sec-Fetch-Site"),
        secFetchMode: request.headers.get("Sec-Fetch-Mode"),
        secFetchDest: request.headers.get("Sec-Fetch-Dest"),
        botManagementAvailable: bot.available,
        botScore: bot.score,
        ja4: bot.ja4,
        turnstileConfigured: turnstileSecret !== null,
      },
      note:
        mode === "turnstile-siteverify"
          ? "Turnstile token redeemed at Siteverify; attestation is single-use for one mint."
          : "Demo attestation: Fetch Metadata only (forgeable by curl). Configure TURNSTILE_SECRET_KEY for a real browser challenge.",
    },
    200,
    request,
  );
}

async function handleProxyInfer(request: Request, env: Env): Promise<Response> {
  const token = readAccessToken(request);
  if (!token) {
    return jsonResponse(
      {
        ok: false,
        error: "missing_token",
        reason: "Authorization: Bearer <token> (or DPoP <token>) header is required",
      },
      401,
      request,
    );
  }

  const unverified = parseUnverifiedTokenPayload(token);
  if (!unverified) {
    return jsonResponse(
      { ok: false, error: "malformed_token", reason: "Token format or unverified claims are invalid" },
      401,
      request,
    );
  }

  const requestOrigin = resolveRequestOrigin(request);
  if (!isOriginAllowed(requestOrigin)) {
    return jsonResponse(
      {
        ok: false,
        error: "origin_denied",
        reason: `Request origin "${requestOrigin ?? ""}" is not in the server allowlist`,
        origin: requestOrigin,
      },
      403,
      request,
    );
  }

  const parsedBody = await readOptionalJsonBody(request);
  if (!parsedBody.ok) {
    return jsonResponse({ ok: false, error: "invalid_request", reason: parsedBody.reason }, 400, request);
  }

  let prompt = "Inspect keyless browser proxy boundary and ephemeral token constraints.";
  if ("prompt" in parsedBody.data) {
    if (typeof parsedBody.data.prompt !== "string" || parsedBody.data.prompt.trim().length === 0) {
      return jsonResponse(
        { ok: false, error: "invalid_request", reason: "prompt must be a non-empty string" },
        400,
        request,
      );
    }
    prompt = parsedBody.data.prompt.trim();
  }

  const mode = parseAnalysisMode(parsedBody.data.mode);
  const stub = getLedgerStub(env, unverified.sid);
  const ledgerResult = await stub.authorizeAndConsume({
    token,
    requestOrigin: requestOrigin as string,
    mode,
    dpopProof: request.headers.get("DPoP"),
    requestMethod: request.method,
    requestUrl: request.url,
  });

  if (!ledgerResult.ok) {
    console.log(
      JSON.stringify({
        event: "proxy_infer",
        sessionId: unverified.sid,
        status: ledgerResult.status,
        ok: false,
        error: ledgerResult.error,
      }),
    );
    const extra = ledgerResult.error.startsWith("dpop_") ? dpopChallengeHeaders(ledgerResult.error) : undefined;
    return jsonResponse(ledgerResult, ledgerResult.status, request, extra);
  }

  // Real server-side upstream hop: Worker injects X-Upstream-Secret after DO commits quota.
  const upstreamSecret = getUpstreamSecret(env);
  const upstreamReq = new Request("https://upstream.internal/api/_upstream/infer", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Upstream-Secret": upstreamSecret,
      "X-Proxy-Session": ledgerResult.sessionId,
    },
    body: JSON.stringify({ prompt, mode }),
  });
  const upstreamResult = await executeProtectedUpstreamInference(upstreamReq, upstreamSecret);

  if (!upstreamResult.ok) {
    return jsonResponse(upstreamResult, upstreamResult.status, request);
  }

  console.log(
    JSON.stringify({
      event: "proxy_infer",
      sessionId: unverified.sid,
      status: 200,
      ok: true,
      dpopVerified: ledgerResult.dpopVerified,
      upstreamVerified: upstreamResult.upstreamHop.upstreamVerified,
    }),
  );

  return jsonResponse(
    { ...ledgerResult, analysis: upstreamResult.analysis, upstreamHop: upstreamResult.upstreamHop },
    200,
    request,
  );
}

/* -------------------------------------------------------------------------------------------
 * Live curl spoof simulator
 * ----------------------------------------------------------------------------------------- */

interface SimAttempt {
  label: string;
  method: "POST";
  path: string;
  requestHeaders: Record<string, string>;
  curl: string;
  status: number;
  error: string | null;
  reason: string | null;
  blockedBy: string | null;
  mechanism: string;
  granted?: { maxCalls: number; ttlSec: number; serverCapped: boolean; dpopBound: boolean };
}

const LAYER_BY_ERROR: Record<string, string> = {
  origin_denied: "Origin allowlist",
  fetch_metadata_denied: "Fetch Metadata gate (defense in depth)",
  bot_score_low: "Edge bot score / JA4",
  dpop_required: "DPoP sender-constrained key",
  dpop_invalid: "DPoP sender-constrained key",
  dpop_jkt_mismatch: "DPoP sender-constrained key",
  dpop_ath_mismatch: "DPoP sender-constrained key",
  dpop_replay_detected: "DPoP jti replay table",
  attestation_required: "Browser attestation (Turnstile / Privacy Pass contract)",
  attestation_invalid: "Browser attestation (Turnstile / Privacy Pass contract)",
  attestation_expired: "Browser attestation (Turnstile / Privacy Pass contract)",
  attestation_replayed: "Browser attestation (Turnstile / Privacy Pass contract)",
  pow_required: "Adaptive Proof-of-Work",
  invalid_pow: "Adaptive Proof-of-Work",
  pow_insufficient_difficulty: "Adaptive Proof-of-Work",
  mint_rate_limited: "Per-bucket MintRateLimiter window",
  global_budget_exhausted: "Global spend circuit breaker",
  quota_exceeded: "Per-session SQLite quota",
  token_expired: "Short token TTL",
  invalid_signature: "HMAC-SHA256 token signature",
};

const MECHANISM_BY_ERROR: Record<string, string> = {
  fetch_metadata_denied:
    'Raw curl sends no Sec-Fetch-Site / Sec-Fetch-Mode headers, so the gate rejects it. Adding -H "Sec-Fetch-Site: same-origin" -H "Sec-Fetch-Mode: cors" passes; this layer only filters naive scripts.',
  bot_score_low:
    "Cloudflare scored the TLS ClientHello (JA4) and request pattern as automated before any JavaScript ran. Forged HTTP headers do not change the TLS fingerprint.",
  dpop_required:
    "The request carried no DPoP proof. A proof is an ES256 signature over method, URL, time and the token hash; curl cannot produce one without a P-256 private key. A custom script can mint with its OWN key, but cannot use a token bound to someone else's key.",
  dpop_jkt_mismatch:
    "The attacker signed a valid DPoP proof with their own P-256 key. Its RFC 7638 thumbprint does not match the session's cnf.jkt, and the victim's private key is non-extractable (CryptoKey.extractable === false), so it cannot be copied out of the page.",
  dpop_replay_detected:
    "The proof's jti was already recorded in the QuotaLedger dpop_jtis table. A captured proof is valid exactly once.",
  attestation_required:
    "No single-use attestation token. In production the token comes from Turnstile, which requires a real browser to run the challenge; Siteverify rejects missing, forged or reused tokens.",
  attestation_invalid: "The attestation token signature, origin binding or id did not verify.",
  attestation_replayed: "The attestation was already redeemed. Each one authorizes exactly one mint.",
  pow_required:
    "The mint needs a fresh SHA-256 proof-of-work (14 -> 16 -> 18 bits as volume rises). curl alone cannot compute it; a script can, at about 4x CPU cost per +2 bits.",
  pow_insufficient_difficulty: "The challenge was issued at a lower difficulty than the current adaptive level.",
  mint_rate_limited: "This Origin+IP bucket already used its 6 mints for the 60s window. IP rotation defeats this alone.",
  global_budget_exhausted:
    "The global anonymous budget (shared across all IPs) is spent. Rotating IPs or forging Origin cannot create more budget, but real visitors are denied until the window resets.",
  quota_exceeded: "The stolen session's call quota is already spent.",
  token_expired: "The stolen token expired; short TTLs shrink the replay window.",
};

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function buildCurl(url: string, headers: Record<string, string>, body: unknown): string {
  const lines = [`curl -i -X POST ${shellQuote(url)}`];
  for (const [k, v] of Object.entries(headers)) {
    lines.push(`  -H ${shellQuote(`${k}: ${v}`)}`);
  }
  lines.push(`  --data ${shellQuote(JSON.stringify(body))}`);
  return lines.join(" \\\n");
}

async function runSyntheticCurl(
  env: Env,
  url: string,
  headers: Record<string, string>,
  internalHeaders: Record<string, string>,
  body: unknown,
): Promise<{ status: number; data: Record<string, unknown> }> {
  const req = new Request(url, {
    method: "POST",
    headers: { ...headers, ...internalHeaders },
    body: JSON.stringify(body),
  });
  const res = await routeRequest(req, env, { synthetic: true });
  let data: Record<string, unknown> = {};
  try {
    data = (await res.json()) as Record<string, unknown>;
  } catch {
    data = { ok: false, error: "non_json_response" };
  }
  return { status: res.status, data };
}

function describeAttempt(
  label: string,
  path: string,
  curlUrl: string,
  visibleHeaders: Record<string, string>,
  body: unknown,
  result: { status: number; data: Record<string, unknown> },
  successMechanism: string,
): SimAttempt {
  const error = typeof result.data.error === "string" ? result.data.error : null;
  const reason = typeof result.data.reason === "string" ? result.data.reason : null;
  const attempt: SimAttempt = {
    label,
    method: "POST",
    path,
    requestHeaders: visibleHeaders,
    curl: buildCurl(curlUrl, visibleHeaders, body),
    status: result.status,
    error,
    reason,
    blockedBy: result.status === 200 ? null : (error && LAYER_BY_ERROR[error]) || "Server policy",
    mechanism: result.status === 200 ? successMechanism : (error && MECHANISM_BY_ERROR[error]) || reason || "Rejected",
  };
  if (result.status === 200 && typeof result.data.maxCalls === "number" && typeof result.data.ttlSec === "number") {
    attempt.granted = {
      maxCalls: result.data.maxCalls,
      ttlSec: result.data.ttlSec,
      serverCapped: result.data.serverCapped === true,
      dpopBound: result.data.dpopBound === true,
    };
  }
  return attempt;
}

async function handleCurlSpoofSimulation(request: Request, env: Env, url: URL): Promise<Response> {
  const requestOrigin = resolveRequestOrigin(request);
  if (!isOriginAllowed(requestOrigin)) {
    return originDenied(request, requestOrigin, "run the curl spoof simulator");
  }
  const origin = requestOrigin as string;
  const parsedBody = await readOptionalJsonBody(request);
  if (!parsedBody.ok) {
    return jsonResponse({ ok: false, error: "invalid_request", reason: parsedBody.reason }, 400, request);
  }
  const scenario = parsedBody.data.scenario;
  if (scenario !== "spoof-mint" && scenario !== "replay-stolen-token") {
    return jsonResponse(
      { ok: false, error: "invalid_request", reason: 'scenario must be "spoof-mint" or "replay-stolen-token"' },
      400,
      request,
    );
  }

  const policy = await getMintLimiterStub(env, request, origin).getPolicy();
  // What a raw `curl` sends: a forged Origin, a curl User-Agent, and no Sec-Fetch-*, DPoP, PoW or attestation.
  const curlHeaders: Record<string, string> = {
    Origin: origin,
    "Content-Type": "application/json",
    "User-Agent": "curl/8.7.1",
    Accept: "*/*",
  };
  // Not part of the displayed command: keeps the synthetic request in the caller's Origin+IP bucket
  // so it is evaluated against the same live policy switches.
  const internal = { "CF-Connecting-IP": getClientIp(request) };
  const attempts: SimAttempt[] = [];
  const mintUrl = `${url.origin}/api/session/mint`;
  const inferUrl = `${url.origin}/api/proxy/infer`;
  const inferBody = { prompt: "Free inference on someone else's budget via a forged Origin header.", mode: "risk-audit" };

  if (scenario === "spoof-mint") {
    const mintBody = { maxCalls: 25, ttlSec: 600 };
    const mintResult = await runSyntheticCurl(env, mintUrl, curlHeaders, internal, mintBody);
    const granted = mintResult.data;
    attempts.push(
      describeAttempt(
        "1. curl forges Origin and mints an anonymous session",
        "/api/session/mint",
        mintUrl,
        curlHeaders,
        mintBody,
        mintResult,
        granted.serverCapped === true
          ? `Origin was forged and accepted, but server caps clamped the request (25 calls / 600s) to ${String(granted.maxCalls)} calls / ${String(granted.ttlSec)}s. The leak is bounded, not closed.`
          : `Only Origin was checked and curl set it with -H. The script now holds a ${String(granted.maxCalls)}-call / ${String(granted.ttlSec)}s session it never had to load the page for.`,
      ),
    );
    if (mintResult.status === 200 && typeof granted.token === "string") {
      const leakedHeaders = { ...curlHeaders, Authorization: `Bearer ${granted.token}` };
      const inferResult = await runSyntheticCurl(env, inferUrl, leakedHeaders, internal, inferBody);
      attempts.push(
        describeAttempt(
          "2. curl spends the leaked session on the paid upstream",
          "/api/proxy/infer",
          inferUrl,
          { ...curlHeaders, Authorization: "Bearer <token from step 1>" },
          inferBody,
          inferResult,
          "The Worker attached X-Upstream-Secret and ran the upstream call for an anonymous script. Every leaked call is billed to the site operator.",
        ),
      );
    }
  } else {
    const token = parsedBody.data.token;
    if (typeof token !== "string" || !parseUnverifiedTokenPayload(token)) {
      return jsonResponse(
        { ok: false, error: "invalid_request", reason: "replay-stolen-token needs a captured session token in body.token" },
        400,
        request,
      );
    }
    const stolenHeaders = { ...curlHeaders, Authorization: `Bearer ${token}` };
    const replay = await runSyntheticCurl(env, inferUrl, stolenHeaders, internal, inferBody);
    attempts.push(
      describeAttempt(
        "1. curl replays the stolen token without any DPoP proof",
        "/api/proxy/infer",
        inferUrl,
        stolenHeaders,
        inferBody,
        replay,
        "The token is a plain bearer credential: whoever holds the string can spend it from any machine until it expires or the quota runs out.",
      ),
    );

    if (replay.status === 401 && replay.data.error === "dpop_required") {
      // Attacker generates THEIR OWN P-256 key and signs a structurally perfect proof for the stolen token.
      const attackerKey = await generateDpopKeyPair();
      const proof = await createDpopProof({
        privateKey: attackerKey.privateKey,
        publicJwk: attackerKey.publicJwk,
        htm: "POST",
        htu: inferUrl,
        accessToken: token,
      });
      const forgedHeaders = { ...curlHeaders, Authorization: `DPoP ${token}`, DPoP: proof };
      const forged = await runSyntheticCurl(env, inferUrl, forgedHeaders, internal, inferBody);
      attempts.push(
        describeAttempt(
          "2. attacker signs a DPoP proof with their own P-256 key",
          "/api/proxy/infer",
          inferUrl,
          { ...curlHeaders, Authorization: `DPoP ${token}`, DPoP: `${proof.slice(0, 48)}…` },
          inferBody,
          forged,
          "Unexpected: an attacker-key proof was accepted.",
        ),
      );
    }
  }

  const leaked = attempts.some((a) => a.status === 200);
  return jsonResponse(
    {
      ok: true,
      scenario,
      verdict: leaked ? "leaked" : "blocked",
      spoofedOrigin: origin,
      policy,
      attempts,
      caveat:
        "Policy switches in this lab are scoped to your Origin+IP bucket so you can compare layers. In production they are fixed server configuration, not a client-writable endpoint.",
    },
    200,
    request,
  );
}

/* -------------------------------------------------------------------------------------------
 * Router
 * ----------------------------------------------------------------------------------------- */

async function routeRequest(
  request: Request,
  env: Env,
  opts: { synthetic?: boolean } = {},
): Promise<Response> {
  const url = new URL(request.url);
  const { pathname } = url;

  if (pathname.startsWith("/api/") && request.method === "OPTIONS") {
    const originHeader = request.headers.get("Origin");
    const normalized = originHeader ? originHeader.trim() : null;
    if (normalized && isOriginAllowed(normalized)) {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": normalized,
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization, DPoP",
          "Access-Control-Max-Age": "300",
          Vary: "Origin",
        },
      });
    }
    return jsonResponse({ ok: false, error: "origin_denied" }, 403, request);
  }

  if (pathname === "/api/health" && request.method === "GET") {
    const upstreamSecretPrefix = await sha256HexPrefix(getUpstreamSecret(env), 12);
    return jsonResponse(
      {
        ok: true,
        service: "keyless-browser-proxy",
        upstreamSecretConfigured: true,
        upstreamSecretSha256Prefix: upstreamSecretPrefix,
        powDifficultyBits: DEFAULT_POW_DIFFICULTY_BITS,
        turnstileConfigured: getTurnstileSecret(env) !== null,
        defenses: [
          "origin-allowlist",
          "hardened-caps",
          "global-spend-circuit-breaker",
          "adaptive-pow",
          "fetch-metadata",
          "browser-attestation",
          "dpop-rfc9449",
        ],
        allowedOrigins: DEFAULT_ALLOWED_ORIGINS.map((entry) => (typeof entry === "string" ? entry : entry.source)),
      },
      200,
      request,
    );
  }

  if (pathname === "/api/session/mint-policy" && request.method === "GET") {
    const requestOrigin = resolveRequestOrigin(request) ?? url.origin;
    if (!isOriginAllowed(requestOrigin)) {
      return jsonResponse({ ok: false, error: "origin_denied", reason: "Origin is not allowed" }, 403, request);
    }
    const limiter = getMintLimiterStub(env, request, requestOrigin);
    const [rateLimit, policy, globalBudget] = await Promise.all([
      limiter.getStatus(),
      limiter.getPolicy(),
      getGlobalBudgetStub(env).getGlobalBudget(),
    ]);
    return jsonResponse({ ok: true, rateLimit, policy, globalBudget }, 200, request);
  }

  if (pathname === "/api/session/mint-policy" && request.method === "POST") {
    const requestOrigin = resolveRequestOrigin(request);
    if (!isOriginAllowed(requestOrigin)) {
      return originDenied(request, requestOrigin, "change mint policy");
    }
    const parsedBody = await readOptionalJsonBody(request);
    if (!parsedBody.ok) {
      return jsonResponse({ ok: false, error: "invalid_request", reason: parsedBody.reason }, 400, request);
    }
    const limiter = getMintLimiterStub(env, request, requestOrigin as string);
    const { policy, rateLimit } = await limiter.setPolicy(parsePolicyUpdate(parsedBody.data));
    return jsonResponse({ ok: true, rateLimit, policy }, 200, request);
  }

  if (pathname === "/api/session/challenge" && request.method === "POST") {
    const requestOrigin = resolveRequestOrigin(request);
    if (!isOriginAllowed(requestOrigin)) {
      return originDenied(request, requestOrigin, "request PoW challenges");
    }
    const limiter = getMintLimiterStub(env, request, requestOrigin as string);
    const challenge = await limiter.issueChallenge(DEFAULT_POW_DIFFICULTY_BITS);
    return jsonResponse({ ok: true, challenge }, 200, request);
  }

  if (pathname === "/api/session/attest" && request.method === "POST") {
    return handleAttest(request, env, url);
  }

  if (pathname === "/api/session/mint" && request.method === "POST") {
    return handleMint(request, env, url);
  }

  if (pathname === "/api/simulate/curl-spoof" && request.method === "POST") {
    if (opts.synthetic) {
      return jsonResponse({ ok: false, error: "not_found", reason: "Simulator cannot be nested" }, 404, request);
    }
    return handleCurlSpoofSimulation(request, env, url);
  }

  if (pathname === "/api/_upstream/infer" && request.method === "POST") {
    // Direct external probe endpoint: proves upstream rejects requests lacking Worker's X-Upstream-Secret.
    const upstreamRes = await executeProtectedUpstreamInference(request, getUpstreamSecret(env));
    return jsonResponse(upstreamRes, upstreamRes.status, request);
  }

  if (pathname === "/api/proxy/infer" && request.method === "POST") {
    return handleProxyInfer(request, env);
  }

  const ledgerMatch = pathname.match(/^\/api\/session\/([^/]+)\/ledger$/);
  if (ledgerMatch && request.method === "GET") {
    const sessionId = decodeURIComponent(ledgerMatch[1]);
    if (!isValidSessionId(sessionId)) {
      return jsonResponse(
        { ok: false, error: "invalid_session_id", reason: "Session ID format is invalid" },
        400,
        request,
      );
    }

    const token = readAccessToken(request);
    if (!token) {
      return jsonResponse(
        {
          ok: false,
          error: "missing_token",
          reason: "GET /api/session/:id/ledger requires Authorization: Bearer <session-token>",
        },
        401,
        request,
      );
    }

    const originHeader = request.headers.get("Origin");
    const expectedOrigin = originHeader && originHeader.trim().length > 0 ? originHeader.trim() : undefined;
    if (expectedOrigin !== undefined && !isOriginAllowed(expectedOrigin)) {
      return jsonResponse(
        { ok: false, error: "origin_denied", reason: `Origin "${expectedOrigin}" is not allowed` },
        403,
        request,
      );
    }

    const stub = getLedgerStub(env, sessionId);
    const ledgerRes = await stub.getAuthorizedLedger({ token, expectedOrigin });
    return jsonResponse(ledgerRes, ledgerRes.status, request);
  }

  if (pathname.startsWith("/api/")) {
    return jsonResponse(
      { ok: false, error: "not_found", reason: `No API route matches ${request.method} ${pathname}` },
      404,
      request,
    );
  }

  // DocPulse consumer app: serve /app and /app/ directly with 200 (never a trailing-slash redirect).
  if ((pathname === "/app" || pathname === "/app/") && (request.method === "GET" || request.method === "HEAD")) {
    const assetInit = { method: "GET", headers: request.headers };
    let appResponse = await env.ASSETS.fetch(new Request(new URL("/app/", url.origin), assetInit));
    if (appResponse.status >= 300 && appResponse.status < 400) {
      appResponse = await env.ASSETS.fetch(new Request(new URL("/app/index.html", url.origin), assetInit));
    }
    if (appResponse.status >= 300 && appResponse.status < 400) {
      appResponse = await env.ASSETS.fetch(new Request(new URL("/app/index", url.origin), assetInit));
    }
    const body = request.method === "HEAD" ? null : appResponse.body;
    if (request.method === "HEAD") {
      await appResponse.body?.cancel();
    }
    return applyStaticAssetHeaders(
      new Response(body, { status: appResponse.status, headers: appResponse.headers }),
      "/app/",
      request.method,
    );
  }

  const assetResponse = await env.ASSETS.fetch(request);
  if (request.method === "HEAD") {
    await assetResponse.body?.cancel();
  }
  return applyStaticAssetHeaders(assetResponse, pathname, request.method);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      return await routeRequest(request, env);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unknown worker error";
      console.error(
        JSON.stringify({
          event: "unhandled_worker_error",
          error: message,
          path: new URL(request.url).pathname,
        }),
      );
      return jsonResponse({ ok: false, error: "internal_error", reason: "Internal proxy error" }, 500, request);
    }
  },
} satisfies ExportedHandler<Env>;
