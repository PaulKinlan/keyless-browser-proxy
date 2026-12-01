import { DurableObject } from "cloudflare:workers";
import {
  DEFAULT_ALLOWED_ORIGINS,
  generateEphemeralSecret,
  generateSyntheticAnalysis,
  isOriginAllowed,
  isValidSessionId,
  mintSessionToken,
  normalizeCanonicalOrigin,
  parseUnverifiedTokenPayload,
  verifySessionToken,
  type AnalysisMode,
  type SessionTokenHeader,
  type SessionTokenPayload,
  type SyntheticAnalysis,
} from "./token-policy.ts";

export interface AuditEntry {
  seq: number;
  ts: number;
  eventType: string;
  statusCode: number;
  code: string;
  origin: string;
  tokenId: string | null;
  detail: string;
}

export interface QuotaSummary {
  usedCalls: number;
  maxCalls: number;
  remainingCalls: number;
}

export interface MintSessionResult {
  sessionId: string;
  token: string;
  header: SessionTokenHeader;
  payload: SessionTokenPayload;
  maxCalls: number;
  usedCalls: number;
  remainingCalls: number;
  ttlSec: number;
  originMismatchDemo: boolean;
  auditLog: AuditEntry[];
}

export type AuthorizeConsumeResult =
  | {
      ok: true;
      status: 200;
      sessionId: string;
      tokenId: string;
      origin: string;
      quota: QuotaSummary;
      tokenClaims: SessionTokenPayload;
      analysis: SyntheticAnalysis;
      auditLog: AuditEntry[];
    }
  | {
      ok: false;
      status: 401 | 403 | 429;
      error: string;
      reason: string;
      quota?: QuotaSummary;
      auditLog?: AuditEntry[];
    };

export type LedgerResult =
  | { found: false }
  | {
      found: true;
      sessionId: string;
      allowedOrigin: string;
      maxCalls: number;
      usedCalls: number;
      remainingCalls: number;
      ttlSec: number;
      createdAt: number;
      expiresAt: number;
      auditLog: AuditEntry[];
    };

type SessionRow = {
  session_id: string;
  hmac_secret: string;
  allowed_origin: string;
  max_calls: number;
  used_calls: number;
  ttl_sec: number;
  created_at: number;
  expires_at: number;
};

type AuditRow = {
  seq: number;
  ts: number;
  event_type: string;
  status_code: number;
  code: string;
  origin: string;
  token_id: string | null;
  detail: string;
};

const HTML_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

export class QuotaLedger extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS session_state (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          session_id TEXT NOT NULL,
          hmac_secret TEXT NOT NULL,
          allowed_origin TEXT NOT NULL,
          max_calls INTEGER NOT NULL,
          used_calls INTEGER NOT NULL DEFAULT 0,
          ttl_sec INTEGER NOT NULL,
          created_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          ts INTEGER NOT NULL,
          event_type TEXT NOT NULL,
          status_code INTEGER NOT NULL,
          code TEXT NOT NULL,
          origin TEXT NOT NULL,
          token_id TEXT,
          detail TEXT NOT NULL
        );
      `);
    });
  }

  private appendAudit(
    eventType: string,
    statusCode: number,
    code: string,
    origin: string,
    tokenId: string | null,
    detail: string,
  ): void {
    const ts = Math.floor(Date.now() / 1000);
    this.ctx.storage.sql.exec(
      `INSERT INTO audit_log (ts, event_type, status_code, code, origin, token_id, detail)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      ts,
      eventType,
      statusCode,
      code,
      origin,
      tokenId,
      detail,
    );
    this.ctx.storage.sql.exec(
      `DELETE FROM audit_log
       WHERE seq NOT IN (SELECT seq FROM audit_log ORDER BY seq DESC LIMIT 50)`,
    );
  }

  private readSessionRow(): SessionRow | null {
    const rows = this.ctx.storage.sql
      .exec<SessionRow>(
        `SELECT session_id, hmac_secret, allowed_origin, max_calls, used_calls, ttl_sec, created_at, expires_at
         FROM session_state
         WHERE id = 1`,
      )
      .toArray();
    return rows.length > 0 ? rows[0] : null;
  }

  private readAuditRows(): AuditEntry[] {
    const rows = this.ctx.storage.sql
      .exec<AuditRow>(
        `SELECT seq, ts, event_type, status_code, code, origin, token_id, detail
         FROM audit_log
         ORDER BY seq DESC
         LIMIT 50`,
      )
      .toArray();

    return rows.map((row) => ({
      seq: row.seq,
      ts: row.ts,
      eventType: row.event_type,
      statusCode: row.status_code,
      code: row.code,
      origin: row.origin,
      tokenId: row.token_id,
      detail: row.detail,
    }));
  }

  async initSession(input: {
    sessionId: string;
    tokenOrigin: string;
    requestOrigin: string;
    maxCalls: number;
    ttlSec: number;
  }): Promise<MintSessionResult> {
    const hmacSecret = generateEphemeralSecret();
    const nowSec = Math.floor(Date.now() / 1000);
    const minted = await mintSessionToken({
      sessionId: input.sessionId,
      origin: input.tokenOrigin,
      maxCalls: input.maxCalls,
      ttlSec: input.ttlSec,
      hmacSecret,
      nowSec,
    });

    this.ctx.storage.sql.exec(
      `INSERT OR REPLACE INTO session_state (
         id, session_id, hmac_secret, allowed_origin, max_calls, used_calls, ttl_sec, created_at, expires_at
       ) VALUES (1, ?, ?, ?, ?, 0, ?, ?, ?)`,
      input.sessionId,
      hmacSecret,
      input.tokenOrigin,
      input.maxCalls,
      input.ttlSec,
      minted.payload.iat,
      minted.payload.exp,
    );

    const mismatchDemo = input.tokenOrigin !== input.requestOrigin;
    const detail = mismatchDemo
      ? `Minted ${input.maxCalls}-call token bound to ${input.tokenOrigin} (mismatch demo from ${input.requestOrigin})`
      : `Minted ${input.maxCalls}-call token (${input.ttlSec}s TTL) bound to ${input.tokenOrigin}`;

    this.appendAudit("session_minted", 200, "minted", input.requestOrigin, minted.payload.jti, detail);

    return {
      sessionId: input.sessionId,
      token: minted.token,
      header: minted.header,
      payload: minted.payload,
      maxCalls: input.maxCalls,
      usedCalls: 0,
      remainingCalls: input.maxCalls,
      ttlSec: input.ttlSec,
      originMismatchDemo: mismatchDemo,
      auditLog: this.readAuditRows(),
    };
  }

  async authorizeAndConsume(input: {
    token: string;
    requestOrigin: string;
    claimedOrigin: string | null;
    prompt: string;
    mode: AnalysisMode;
    nowSec?: number;
  }): Promise<AuthorizeConsumeResult> {
    const session = this.readSessionRow();
    if (!session) {
      return {
        ok: false,
        status: 401,
        error: "unknown_session",
        reason: "No active QuotaLedger session exists for the supplied token sid",
      };
    }

    const nowSec = typeof input.nowSec === "number" ? input.nowSec : Math.floor(Date.now() / 1000);
    const verification = await verifySessionToken({
      token: input.token,
      expectedOrigin: input.requestOrigin,
      hmacSecret: session.hmac_secret,
      nowSec,
    });

    const currentQuota: QuotaSummary = {
      usedCalls: session.used_calls,
      maxCalls: session.max_calls,
      remainingCalls: Math.max(0, session.max_calls - session.used_calls),
    };

    if (!verification.ok) {
      const status = verification.code === "origin_denied" ? 403 : 401;
      this.appendAudit(
        "infer_rejected",
        status,
        verification.code,
        input.requestOrigin,
        verification.payload?.jti ?? null,
        verification.reason,
      );
      return {
        ok: false,
        status,
        error: verification.code,
        reason: verification.reason,
        quota: currentQuota,
        auditLog: this.readAuditRows(),
      };
    }

    if (input.claimedOrigin !== null) {
      const claimedAllowed = isOriginAllowed(input.claimedOrigin);
      if (!claimedAllowed || input.claimedOrigin !== verification.payload.org) {
        const reason = !claimedAllowed
          ? `X-Claimed-Origin "${input.claimedOrigin}" is not in the server origin allowlist`
          : `X-Claimed-Origin "${input.claimedOrigin}" does not match token bound origin "${verification.payload.org}"`;
        this.appendAudit(
          "infer_rejected",
          403,
          "origin_denied",
          input.claimedOrigin,
          verification.payload.jti,
          reason,
        );
        return {
          ok: false,
          status: 403,
          error: "origin_denied",
          reason,
          quota: currentQuota,
          auditLog: this.readAuditRows(),
        };
      }
    }

    const updated = this.ctx.storage.sql
      .exec<{ used_calls: number; max_calls: number }>(
        `UPDATE session_state
         SET used_calls = used_calls + 1
         WHERE id = 1 AND used_calls < max_calls
         RETURNING used_calls, max_calls`,
      )
      .toArray();

    if (updated.length === 0) {
      const reason = `Session quota exhausted (${session.used_calls}/${session.max_calls} calls consumed)`;
      this.appendAudit(
        "infer_rejected",
        429,
        "quota_exceeded",
        input.requestOrigin,
        verification.payload.jti,
        reason,
      );
      return {
        ok: false,
        status: 429,
        error: "quota_exceeded",
        reason,
        quota: {
          usedCalls: session.used_calls,
          maxCalls: session.max_calls,
          remainingCalls: 0,
        },
        auditLog: this.readAuditRows(),
      };
    }

    const updatedRow = updated[0];
    const analysis = generateSyntheticAnalysis(input.prompt, input.mode);
    const quota: QuotaSummary = {
      usedCalls: updatedRow.used_calls,
      maxCalls: updatedRow.max_calls,
      remainingCalls: Math.max(0, updatedRow.max_calls - updatedRow.used_calls),
    };

    this.appendAudit(
      "infer_accepted",
      200,
      "ok",
      input.requestOrigin,
      verification.payload.jti,
      `Mode=${analysis.mode}; digest=${analysis.inputDigest}; calls=${quota.usedCalls}/${quota.maxCalls}`,
    );

    return {
      ok: true,
      status: 200,
      sessionId: session.session_id,
      tokenId: verification.payload.jti,
      origin: input.requestOrigin,
      quota,
      tokenClaims: verification.payload,
      analysis,
      auditLog: this.readAuditRows(),
    };
  }

  async getLedger(): Promise<LedgerResult> {
    const session = this.readSessionRow();
    if (!session) {
      return { found: false };
    }
    return {
      found: true,
      sessionId: session.session_id,
      allowedOrigin: session.allowed_origin,
      maxCalls: session.max_calls,
      usedCalls: session.used_calls,
      remainingCalls: Math.max(0, session.max_calls - session.used_calls),
      ttlSec: session.ttl_sec,
      createdAt: session.created_at,
      expiresAt: session.expires_at,
      auditLog: this.readAuditRows(),
    };
  }
}

function getLedgerStub(env: Env, sessionId: string): DurableObjectStub<QuotaLedger> {
  return env.QUOTA_LEDGER.get(env.QUOTA_LEDGER.idFromName(sessionId));
}

function resolveRequestOrigin(request: Request): string | null {
  const originHeader = request.headers.get("Origin");
  if (originHeader !== null) {
    return originHeader.trim();
  }
  const refererHeader = request.headers.get("Referer");
  if (refererHeader) {
    try {
      return new URL(refererHeader).origin;
    } catch {
      return null;
    }
  }
  return new URL(request.url).origin;
}

function applyApiHeaders(response: Response, request: Request): Response {
  const headers = new Headers(response.headers);
  headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Vary", "Origin");

  const originHeader = request.headers.get("Origin");
  if (originHeader && isOriginAllowed(originHeader.trim())) {
    headers.set("Access-Control-Allow-Origin", originHeader.trim());
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function jsonResponse(data: unknown, status: number, request: Request): Response {
  return applyApiHeaders(Response.json(data, { status }), request);
}

async function readOptionalJsonBody(request: Request): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; reason: string }> {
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
              "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Claimed-Origin",
              "Access-Control-Max-Age": "300",
              Vary: "Origin",
            },
          });
        }
        return jsonResponse({ ok: false, error: "origin_denied" }, 403, request);
      }

      if (pathname === "/" || pathname === "/index.html") {
        const assetResponse = await env.ASSETS.fetch(request);
        const headers = new Headers(assetResponse.headers);
        headers.set("Content-Security-Policy", HTML_CSP);
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
        headers.set("Permissions-Policy", "interest-cohort=()");
        headers.set("Cache-Control", "public, max-age=0, must-revalidate");
        return new Response(assetResponse.body, {
          status: assetResponse.status,
          statusText: assetResponse.statusText,
          headers,
        });
      }

      if (pathname === "/api/health" && request.method === "GET") {
        return jsonResponse(
          {
            ok: true,
            service: "keyless-browser-proxy",
            staticSecretsInBundle: 0,
            allowedOrigins: DEFAULT_ALLOWED_ORIGINS.map((entry) =>
              typeof entry === "string" ? entry : entry.source,
            ),
          },
          200,
          request,
        );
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
            typeof parsedBody.data.bindOrigin === "string" ? parsedBody.data.bindOrigin.trim() : null,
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
          }),
        );

        return jsonResponse({ ok: true, ...result }, 200, request);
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
          if (typeof parsedBody.data.prompt !== "string" || parsedBody.data.prompt.trim().length === 0) {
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
        const claimedOriginHeader = request.headers.get("X-Claimed-Origin");
        const claimedOrigin = claimedOriginHeader !== null ? claimedOriginHeader.trim() : null;

        const stub = getLedgerStub(env, unverified.sid);
        const result = await stub.authorizeAndConsume({
          token,
          requestOrigin: requestOrigin as string,
          claimedOrigin,
          prompt,
          mode,
        });

        console.log(
          JSON.stringify({
            event: "proxy_infer",
            sessionId: unverified.sid,
            status: result.status,
            ok: result.ok,
            error: result.ok ? null : result.error,
          }),
        );

        return jsonResponse(result, result.status, request);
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

        const stub = getLedgerStub(env, sessionId);
        const ledger = await stub.getLedger();
        if (!ledger.found) {
          return jsonResponse(
            { ok: false, error: "session_not_found", reason: "Session ledger not found" },
            404,
            request,
          );
        }

        return jsonResponse({ ok: true, ...ledger }, 200, request);
      }

      if (pathname.startsWith("/api/")) {
        return jsonResponse(
          { ok: false, error: "not_found", reason: `No API route matches ${request.method} ${pathname}` },
          404,
          request,
        );
      }

      return env.ASSETS.fetch(request);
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
