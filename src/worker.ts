import { DurableObject } from "cloudflare:workers";
import {
  MintRateLimiterStore,
  QuotaLedgerStore,
  type AuditEntry,
  type AuthorizeConsumeResult,
  type ConsumeMintSlotResult,
  type DurableStorageAdapter,
  type LedgerResult,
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
  executeProtectedUpstreamInference,
  generateEphemeralSecret,
  isOriginAllowed,
  isValidSessionId,
  normalizeCanonicalOrigin,
  parseUnverifiedTokenPayload,
  sha256HexPrefix,
  type AnalysisMode,
} from "./token-policy.ts";

export type {
  AuditEntry,
  AuthorizeConsumeResult,
  ConsumeMintSlotResult,
  LedgerResult,
  MintRateLimitStatus,
  MintSessionResult,
  PowChallengeRecord,
  QuotaSummary,
};

/**
 * Isolate-local fallback secret used when UPSTREAM_API_SECRET is not provisioned as a Wrangler secret.
 * Lazily generated inside request handlers (Cloudflare Workers forbids crypto.getRandomValues in global scope)
 * and never exposed in public assets or HTTP responses.
 */
let runtimeUpstreamSecret: string | null = null;

function getUpstreamSecret(env: Env): string {
  const configured = (env as Env & { UPSTREAM_API_SECRET?: string }).UPSTREAM_API_SECRET;
  if (typeof configured === "string" && configured.length >= 16) {
    return configured;
  }
  if (runtimeUpstreamSecret === null) {
    runtimeUpstreamSecret = `kbp_upstream_${generateEphemeralSecret()}`;
  }
  return runtimeUpstreamSecret;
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
  }): Promise<MintSessionResult> {
    return this.store.initSession(input);
  }

  async authorizeAndConsume(input: {
    token: string;
    requestOrigin: string;
    mode: AnalysisMode;
    nowSec?: number;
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

  async setPowRequired(required: boolean): Promise<MintRateLimitStatus> {
    return this.store.setPowRequired(required);
  }

  async issueChallenge(difficultyBits?: number): Promise<PowChallengeRecord> {
    return this.store.issueChallenge(difficultyBits ?? DEFAULT_POW_DIFFICULTY_BITS);
  }

  async consumeMintSlot(input?: {
    pow?: { challengeId?: unknown; solution?: unknown } | null;
    forcePowCheck?: boolean;
  }): Promise<ConsumeMintSlotResult> {
    return this.store.consumeMintSlot(input);
  }

  override async alarm(): Promise<void> {
    const result = await this.store.handleAlarm();
    console.log(JSON.stringify({ event: "mint_rate_limiter_alarm", ...result }));
  }
}

function getLedgerStub(env: Env, sessionId: string): DurableObjectStub<QuotaLedger> {
  return env.QUOTA_LEDGER.get(env.QUOTA_LEDGER.idFromName(sessionId));
}

function getMintLimiterStub(
  env: Env,
  request: Request,
  origin: string,
): DurableObjectStub<MintRateLimiter> {
  const clientIp =
    request.headers.get("CF-Connecting-IP")?.trim() ||
    request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
    "local";
  const bucketKey = `${origin}|${clientIp}`;
  return env.MINT_RATE_LIMITER.get(env.MINT_RATE_LIMITER.idFromName(bucketKey));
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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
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
              "Access-Control-Allow-Headers": "Content-Type, Authorization",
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
            allowedOrigins: DEFAULT_ALLOWED_ORIGINS.map((entry) =>
              typeof entry === "string" ? entry : entry.source,
            ),
          },
          200,
          request,
        );
      }

      if (pathname === "/api/session/mint-policy" && request.method === "GET") {
        const requestOrigin = resolveRequestOrigin(request) ?? url.origin;
        if (!isOriginAllowed(requestOrigin)) {
          return jsonResponse(
            { ok: false, error: "origin_denied", reason: "Origin is not allowed" },
            403,
            request,
          );
        }
        const limiter = getMintLimiterStub(env, request, requestOrigin);
        const rateLimit = await limiter.getStatus();
        return jsonResponse({ ok: true, rateLimit }, 200, request);
      }

      if (pathname === "/api/session/mint-policy" && request.method === "POST") {
        const requestOrigin = resolveRequestOrigin(request);
        if (!isOriginAllowed(requestOrigin)) {
          return jsonResponse(
            {
              ok: false,
              error: "origin_denied",
              reason: `Request origin "${requestOrigin ?? ""}" is not allowed`,
            },
            403,
            request,
          );
        }
        const parsedBody = await readOptionalJsonBody(request);
        if (!parsedBody.ok) {
          return jsonResponse(
            { ok: false, error: "invalid_request", reason: parsedBody.reason },
            400,
            request,
          );
        }
        const powRequired = parsedBody.data.powRequired === true;
        const limiter = getMintLimiterStub(env, request, requestOrigin as string);
        const rateLimit = await limiter.setPowRequired(powRequired);
        return jsonResponse({ ok: true, rateLimit }, 200, request);
      }

      if (pathname === "/api/session/challenge" && request.method === "POST") {
        const requestOrigin = resolveRequestOrigin(request);
        if (!isOriginAllowed(requestOrigin)) {
          return jsonResponse(
            {
              ok: false,
              error: "origin_denied",
              reason: `Request origin "${requestOrigin ?? ""}" is not allowed to request PoW challenges`,
            },
            403,
            request,
          );
        }
        const limiter = getMintLimiterStub(env, request, requestOrigin as string);
        const challenge = await limiter.issueChallenge(DEFAULT_POW_DIFFICULTY_BITS);
        return jsonResponse({ ok: true, challenge }, 200, request);
      }

      if (pathname === "/api/session/mint" && request.method === "POST") {
        const requestOrigin = resolveRequestOrigin(request);
        if (!isOriginAllowed(requestOrigin)) {
          return jsonResponse(
            {
              ok: false,
              error: "origin_denied",
              reason: `Request origin "${requestOrigin ?? ""}" is not allowed to mint session tokens`,
              origin: requestOrigin,
            },
            403,
            request,
          );
        }

        const parsedBody = await readOptionalJsonBody(request);
        if (!parsedBody.ok) {
          return jsonResponse(
            { ok: false, error: "invalid_request", reason: parsedBody.reason },
            400,
            request,
          );
        }

        const maxCalls = clampInt(parsedBody.data.maxCalls, 3, 1, 25);
        const ttlSec = clampInt(parsedBody.data.ttlSec, 120, 5, 600);

        let tokenOrigin = requestOrigin as string;
        if (parsedBody.data.bindOrigin !== undefined && parsedBody.data.bindOrigin !== "") {
          const normalizedBind = normalizeCanonicalOrigin(
            typeof parsedBody.data.bindOrigin === "string"
              ? parsedBody.data.bindOrigin.trim()
              : null,
          );
          if (!normalizedBind) {
            return jsonResponse(
              {
                ok: false,
                error: "invalid_request",
                reason: "bindOrigin must be a canonical http:// or https:// origin",
              },
              400,
              request,
            );
          }
          tokenOrigin = normalizedBind;
        }

        const powPayload =
          parsedBody.data.pow && typeof parsedBody.data.pow === "object"
            ? (parsedBody.data.pow as { challengeId?: unknown; solution?: unknown })
            : null;
        const forcePowCheck = parsedBody.data.requirePow === true;

        const limiter = getMintLimiterStub(env, request, requestOrigin as string);
        const gateResult = await limiter.consumeMintSlot({
          pow: powPayload,
          forcePowCheck,
        });

        if (!gateResult.ok) {
          const extraHeaders: Record<string, string> | undefined =
            gateResult.retryAfterSec !== undefined
              ? { "Retry-After": String(gateResult.retryAfterSec) }
              : undefined;
          return jsonResponse(gateResult, gateResult.status, request, extraHeaders);
        }

        const sessionId = crypto.randomUUID();
        const stub = getLedgerStub(env, sessionId);
        const result = await stub.initSession({
          sessionId,
          tokenOrigin,
          requestOrigin: requestOrigin as string,
          maxCalls,
          ttlSec,
        });

        console.log(
          JSON.stringify({
            event: "session_minted",
            sessionId,
            requestOrigin,
            tokenOrigin,
            maxCalls,
            ttlSec,
            powVerified: gateResult.powVerified,
            mintCount: gateResult.rateLimit.mintCount,
          }),
        );

        return jsonResponse(
          {
            ok: true,
            ...result,
            rateLimit: gateResult.rateLimit,
            powVerified: gateResult.powVerified,
            powLeadingZeroBits: gateResult.powLeadingZeroBits,
          },
          200,
          request,
        );
      }

      if (pathname === "/api/_upstream/infer" && request.method === "POST") {
        // Direct external probe endpoint: proves upstream rejects requests lacking Worker's X-Upstream-Secret.
        const upstreamRes = await executeProtectedUpstreamInference(
          request,
          getUpstreamSecret(env),
        );
        return jsonResponse(upstreamRes, upstreamRes.status, request);
      }

      if (pathname === "/api/proxy/infer" && request.method === "POST") {
        const authHeader = request.headers.get("Authorization");
        if (!authHeader || !authHeader.toLowerCase().startsWith("bearer ")) {
          return jsonResponse(
            {
              ok: false,
              error: "missing_token",
              reason: "Authorization: Bearer <token> header is required",
            },
            401,
            request,
          );
        }

        const token = authHeader.slice(7).trim();
        if (!token) {
          return jsonResponse(
            {
              ok: false,
              error: "missing_token",
              reason: "Authorization Bearer token is empty",
            },
            401,
            request,
          );
        }

        const unverified = parseUnverifiedTokenPayload(token);
        if (!unverified) {
          return jsonResponse(
            {
              ok: false,
              error: "malformed_token",
              reason: "Token format or unverified claims are invalid",
            },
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
          return jsonResponse(
            { ok: false, error: "invalid_request", reason: parsedBody.reason },
            400,
            request,
          );
        }

        let prompt = "Inspect keyless browser proxy boundary and ephemeral token constraints.";
        if ("prompt" in parsedBody.data) {
          if (
            typeof parsedBody.data.prompt !== "string" ||
            parsedBody.data.prompt.trim().length === 0
          ) {
            return jsonResponse(
              {
                ok: false,
                error: "invalid_request",
                reason: "prompt must be a non-empty string",
              },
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
          return jsonResponse(ledgerResult, ledgerResult.status, request);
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
        const upstreamResult = await executeProtectedUpstreamInference(
          upstreamReq,
          upstreamSecret,
        );

        if (!upstreamResult.ok) {
          return jsonResponse(upstreamResult, upstreamResult.status, request);
        }

        console.log(
          JSON.stringify({
            event: "proxy_infer",
            sessionId: unverified.sid,
            status: 200,
            ok: true,
            upstreamVerified: upstreamResult.upstreamHop.upstreamVerified,
          }),
        );

        return jsonResponse(
          {
            ...ledgerResult,
            analysis: upstreamResult.analysis,
            upstreamHop: upstreamResult.upstreamHop,
          },
          200,
          request,
        );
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

        const authHeader = request.headers.get("Authorization");
        if (!authHeader || !authHeader.toLowerCase().startsWith("bearer ")) {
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
        const token = authHeader.slice(7).trim();
        if (!token) {
          return jsonResponse(
            { ok: false, error: "missing_token", reason: "Authorization Bearer token is empty" },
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
          {
            ok: false,
            error: "not_found",
            reason: `No API route matches ${request.method} ${pathname}`,
          },
          404,
          request,
        );
      }

      const assetResponse = await env.ASSETS.fetch(request);
      if (request.method === "HEAD") {
        await assetResponse.body?.cancel();
      }
      return applyStaticAssetHeaders(assetResponse, pathname, request.method);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unknown worker error";
      console.error(
        JSON.stringify({
          event: "unhandled_worker_error",
          error: message,
          path: new URL(request.url).pathname,
        }),
      );
      return jsonResponse(
        { ok: false, error: "internal_error", reason: "Internal proxy error" },
        500,
        request,
      );
    }
  },
} satisfies ExportedHandler<Env>;
