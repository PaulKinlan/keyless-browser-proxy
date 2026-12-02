import {
  DEFAULT_POW_DIFFICULTY_BITS,
  adaptivePowDifficulty,
  generateEphemeralSecret,
  mintSessionToken,
  signAttestationToken,
  verifyAttestationToken,
  verifyDpopProof,
  verifyPowSolution,
  verifySessionToken,
  type AttestationMode,
  type SessionTokenHeader,
  type SessionTokenPayload,
} from "./token-policy.ts";

export type SqlRowValue = string | number | null | ArrayBuffer;

export interface DurableStorageAdapter {
  sqlExec<T extends Record<string, SqlRowValue> = Record<string, SqlRowValue>>(
    query: string,
    ...bindings: unknown[]
  ): T[];
  setAlarm(scheduledTimeMs: number): Promise<void>;
  deleteAll(): Promise<void>;
}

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
  dpopBound: boolean;
  dpopJkt: string | null;
  auditLog: AuditEntry[];
}

export type DpopRejectCode =
  | "dpop_required"
  | "dpop_invalid"
  | "dpop_jkt_mismatch"
  | "dpop_ath_mismatch"
  | "dpop_replay_detected";

export type AuthorizeConsumeResult =
  | {
      ok: true;
      status: 200;
      sessionId: string;
      tokenId: string;
      origin: string;
      quota: QuotaSummary;
      tokenClaims: SessionTokenPayload;
      dpopVerified: boolean;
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
      dpopJkt: string | null;
      auditLog: AuditEntry[];
    };

export interface MintRateLimitStatus {
  mintCount: number;
  maxMints: number;
  remainingMints: number;
  windowSec: number;
  windowResetAt: number;
  powRequired: boolean;
  /** Difficulty the next PoW challenge will carry (escalates 14 -> 16 -> 18 when adaptivePow is on). */
  powDifficultyBits: number;
}

/**
 * Visitor-scoped (Origin + IP bucket) defense switches for the lab. In production these would be
 * fixed server configuration rather than a client-writable endpoint.
 */
export interface MintPolicy {
  powRequired: boolean;
  adaptivePow: boolean;
  hardenedCaps: boolean;
  dpopRequired: boolean;
  requireAttestation: boolean;
  requireFetchMetadata: boolean;
}

export type MintPolicyUpdate = Partial<MintPolicy>;

export interface GlobalBudgetStatus {
  scope: "global:anonymous-budget";
  mintCount: number;
  maxMints: number;
  remainingMints: number;
  windowSec: number;
  windowResetAt: number;
}

export type ConsumeGlobalBudgetResult =
  | { ok: true; status: 200; globalBudget: GlobalBudgetStatus }
  | {
      ok: false;
      status: 429;
      error: "global_budget_exhausted";
      reason: string;
      retryAfterSec: number;
      globalBudget: GlobalBudgetStatus;
    };

export interface AttestationRecord {
  token: string;
  aid: string;
  mode: AttestationMode;
  expiresAt: number;
}

export interface PowChallengeRecord {
  challengeId: string;
  nonce: string;
  difficultyBits: number;
  expiresAt: number;
}

export type ConsumeMintSlotResult =
  | {
      ok: true;
      status: 200;
      rateLimit: MintRateLimitStatus;
      powVerified: boolean;
      powLeadingZeroBits?: number;
      attestationVerified: boolean;
      attestationMode?: AttestationMode;
    }
  | {
      ok: false;
      status: 403 | 429;
      error:
        | "pow_required"
        | "invalid_pow"
        | "pow_expired"
        | "pow_replayed"
        | "pow_insufficient_difficulty"
        | "attestation_required"
        | "attestation_invalid"
        | "attestation_expired"
        | "attestation_replayed"
        | "mint_rate_limited";
      reason: string;
      retryAfterSec?: number;
      rateLimit: MintRateLimitStatus;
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

type MintWindowRow = {
  window_start: number;
  mint_count: number;
  window_sec: number;
  max_mints: number;
  pow_required: number;
};

type PowChallengeRow = {
  challenge_id: string;
  nonce: string;
  difficulty_bits: number;
  created_at: number;
  expires_at: number;
  used: number;
};

export const GLOBAL_MINT_MAX_CALLS = 6;
export const GLOBAL_MINT_WINDOW_SEC = 60;
export const POW_CHALLENGE_TTL_SEC = 60;
export const SESSION_CLEANUP_GRACE_SEC = 60;
/** Aggregate anonymous mint budget across ALL Origin+IP buckets (DO instance "global:anonymous-budget"). */
export const GLOBAL_ANON_BUDGET_MAX_MINTS = 240;
export const GLOBAL_ANON_BUDGET_WINDOW_SEC = 600;
export const ATTESTATION_TTL_SEC = 60;
export const DPOP_JTI_RETENTION_SEC = 300;
export const HARDENED_MAX_CALLS = 2;
export const HARDENED_TTL_SEC = 30;

type PolicyRow = {
  hardened_caps: number;
  dpop_required: number;
  require_attestation: number;
  require_fetch_metadata: number;
  adaptive_pow: number;
};

type GlobalBudgetRow = {
  window_start: number;
  mint_count: number;
  window_sec: number;
  max_mints: number;
};

type AttestationRow = {
  aid: string;
  expires_at: number;
  used: number;
};

export class QuotaLedgerStore {
  private readonly storage: DurableStorageAdapter;

  constructor(storage: DurableStorageAdapter) {
    this.storage = storage;
  }

  ensureSchema(): void {
    this.storage.sqlExec(`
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
      CREATE TABLE IF NOT EXISTS session_dpop (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        jkt TEXT NOT NULL,
        bound_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS dpop_jtis (
        jti TEXT PRIMARY KEY,
        seen_at INTEGER NOT NULL
      );
    `);
  }

  private readBoundJkt(): string | null {
    const rows = this.storage.sqlExec<{ jkt: string }>(`SELECT jkt FROM session_dpop WHERE id = 1`);
    return rows.length > 0 ? rows[0].jkt : null;
  }

  /**
   * Atomically records a DPoP proof `jti`. Returns false when the jti was already seen
   * (single-use replay detection; the PRIMARY KEY makes the insert race-free inside the DO).
   */
  private recordDpopJti(jti: string, nowSec: number): boolean {
    this.storage.sqlExec(`DELETE FROM dpop_jtis WHERE seen_at < ?`, nowSec - DPOP_JTI_RETENTION_SEC);
    const inserted = this.storage.sqlExec<{ jti: string }>(
      `INSERT INTO dpop_jtis (jti, seen_at) VALUES (?, ?)
       ON CONFLICT(jti) DO NOTHING
       RETURNING jti`,
      jti,
      nowSec,
    );
    return inserted.length > 0;
  }

  private appendAudit(
    eventType: string,
    statusCode: number,
    code: string,
    origin: string,
    tokenId: string | null,
    detail: string,
    nowSec: number,
  ): void {
    this.storage.sqlExec(
      `INSERT INTO audit_log (ts, event_type, status_code, code, origin, token_id, detail)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      nowSec,
      eventType,
      statusCode,
      code,
      origin,
      tokenId,
      detail,
    );
    this.storage.sqlExec(
      `DELETE FROM audit_log
       WHERE seq NOT IN (SELECT seq FROM audit_log ORDER BY seq DESC LIMIT 50)`,
    );
  }

  private readSessionRow(): SessionRow | null {
    const rows = this.storage.sqlExec<SessionRow>(
      `SELECT session_id, hmac_secret, allowed_origin, max_calls, used_calls, ttl_sec, created_at, expires_at
       FROM session_state
       WHERE id = 1`,
    );
    return rows.length > 0 ? rows[0] : null;
  }

  private readAuditRows(): AuditEntry[] {
    const rows = this.storage.sqlExec<AuditRow>(
      `SELECT seq, ts, event_type, status_code, code, origin, token_id, detail
       FROM audit_log
       ORDER BY seq DESC
       LIMIT 50`,
    );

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
    nowSec?: number;
    dpopJkt?: string | null;
    dpopMintJti?: string | null;
    serverCapped?: boolean;
  }): Promise<MintSessionResult> {
    this.ensureSchema();
    const hmacSecret = generateEphemeralSecret();
    const nowSec = typeof input.nowSec === "number" ? input.nowSec : Math.floor(Date.now() / 1000);
    const dpopJkt = typeof input.dpopJkt === "string" && input.dpopJkt.length > 0 ? input.dpopJkt : null;
    const minted = await mintSessionToken({
      sessionId: input.sessionId,
      origin: input.tokenOrigin,
      maxCalls: input.maxCalls,
      ttlSec: input.ttlSec,
      hmacSecret,
      nowSec,
      dpopJkt,
    });

    this.storage.sqlExec(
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

    if (dpopJkt) {
      this.storage.sqlExec(
        `INSERT OR REPLACE INTO session_dpop (id, jkt, bound_at) VALUES (1, ?, ?)`,
        dpopJkt,
        nowSec,
      );
      if (typeof input.dpopMintJti === "string" && input.dpopMintJti.length > 0) {
        this.recordDpopJti(input.dpopMintJti, nowSec);
      }
    } else {
      this.storage.sqlExec(`DELETE FROM session_dpop`);
    }

    const mismatchDemo = input.tokenOrigin !== input.requestOrigin;
    const extras = [
      dpopJkt ? `DPoP-bound jkt=${dpopJkt.slice(0, 12)}…` : "bearer (no DPoP)",
      input.serverCapped ? "server-capped" : "",
    ]
      .filter(Boolean)
      .join("; ");
    const detail = mismatchDemo
      ? `Minted ${input.maxCalls}-call token bound to ${input.tokenOrigin} (mismatch demo from ${input.requestOrigin}); ${extras}`
      : `Minted ${input.maxCalls}-call token (${input.ttlSec}s TTL) bound to ${input.tokenOrigin}; ${extras}`;

    this.appendAudit("session_minted", 200, "minted", input.requestOrigin, minted.payload.jti, detail, nowSec);

    await this.storage.setAlarm((minted.payload.exp + SESSION_CLEANUP_GRACE_SEC) * 1000);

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
      dpopBound: dpopJkt !== null,
      dpopJkt,
      auditLog: this.readAuditRows(),
    };
  }

  async authorizeAndConsume(input: {
    token: string;
    requestOrigin: string;
    mode: string;
    nowSec?: number;
    dpopProof?: string | null;
    requestMethod?: string;
    requestUrl?: string;
  }): Promise<AuthorizeConsumeResult> {
    this.ensureSchema();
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
        nowSec,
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

    // RFC 9449 sender-constraint: a DPoP-bound session requires a fresh proof signed by the bound key.
    const boundJkt = this.readBoundJkt() ?? verification.payload.cnf?.jkt ?? null;
    let dpopVerified = false;
    if (boundJkt) {
      const rejectDpop = (code: DpopRejectCode, reason: string): AuthorizeConsumeResult => {
        this.appendAudit("infer_rejected", 401, code, input.requestOrigin, verification.payload.jti, reason, nowSec);
        return {
          ok: false,
          status: 401,
          error: code,
          reason,
          quota: currentQuota,
          auditLog: this.readAuditRows(),
        };
      };

      if (typeof input.dpopProof !== "string" || input.dpopProof.trim().length === 0) {
        return rejectDpop(
          "dpop_required",
          "Session is DPoP-bound (cnf.jkt); request carried no DPoP proof signed by the bound P-256 key",
        );
      }
      if (typeof input.requestUrl !== "string" || typeof input.requestMethod !== "string") {
        return rejectDpop("dpop_invalid", "Request method/URL unavailable for DPoP htm/htu check");
      }
      const proof = await verifyDpopProof({
        proofJwt: input.dpopProof.trim(),
        expectedMethod: input.requestMethod,
        expectedUrl: input.requestUrl,
        expectedAccessToken: input.token,
        nowSec,
      });
      if (!proof.ok) {
        return rejectDpop(proof.code, proof.reason);
      }
      if (proof.jkt !== boundJkt) {
        return rejectDpop(
          "dpop_jkt_mismatch",
          `DPoP proof key thumbprint ${proof.jkt.slice(0, 12)}… does not match bound jkt ${boundJkt.slice(0, 12)}…`,
        );
      }
      if (!this.recordDpopJti(proof.jti, nowSec)) {
        return rejectDpop(
          "dpop_replay_detected",
          `DPoP proof jti ${proof.jti.slice(0, 12)}… was already redeemed; every proof is single-use`,
        );
      }
      dpopVerified = true;
    }

    const updated = this.storage.sqlExec<{ used_calls: number; max_calls: number }>(
      `UPDATE session_state
       SET used_calls = used_calls + 1
       WHERE id = 1 AND used_calls < max_calls
       RETURNING used_calls, max_calls`,
    );

    if (updated.length === 0) {
      const latest = this.readSessionRow() ?? session;
      const reason = `Session quota exhausted (${latest.used_calls}/${latest.max_calls} calls consumed)`;
      this.appendAudit(
        "infer_rejected",
        429,
        "quota_exceeded",
        input.requestOrigin,
        verification.payload.jti,
        reason,
        nowSec,
      );
      return {
        ok: false,
        status: 429,
        error: "quota_exceeded",
        reason,
        quota: {
          usedCalls: latest.used_calls,
          maxCalls: latest.max_calls,
          remainingCalls: 0,
        },
        auditLog: this.readAuditRows(),
      };
    }

    const updatedRow = updated[0];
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
      `Mode=${input.mode}; calls=${quota.usedCalls}/${quota.maxCalls}; ${dpopVerified ? "DPoP proof verified; " : ""}dispatched to upstream with server secret`,
      nowSec,
    );

    return {
      ok: true,
      status: 200,
      sessionId: session.session_id,
      tokenId: verification.payload.jti,
      origin: input.requestOrigin,
      quota,
      tokenClaims: verification.payload,
      dpopVerified,
      auditLog: this.readAuditRows(),
    };
  }

  getLedger(): LedgerResult {
    this.ensureSchema();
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
      dpopJkt: this.readBoundJkt(),
      auditLog: this.readAuditRows(),
    };
  }

  async getAuthorizedLedger(input: {
    token: string;
    expectedOrigin?: string;
    nowSec?: number;
  }): Promise<
    | ({ ok: true; status: 200 } & Extract<LedgerResult, { found: true }>)
    | { ok: false; status: 401 | 403 | 404; error: string; reason: string }
  > {
    this.ensureSchema();
    const session = this.readSessionRow();
    if (!session) {
      return {
        ok: false,
        status: 404,
        error: "session_not_found",
        reason: "Session ledger not found",
      };
    }

    const nowSec = typeof input.nowSec === "number" ? input.nowSec : Math.floor(Date.now() / 1000);
    const verification = await verifySessionToken({
      token: input.token,
      expectedOrigin: input.expectedOrigin,
      hmacSecret: session.hmac_secret,
      nowSec,
    });
    if (!verification.ok) {
      return {
        ok: false,
        status: verification.code === "origin_denied" ? 403 : 401,
        error: verification.code,
        reason: verification.reason,
      };
    }

    if (verification.payload.sid !== session.session_id) {
      return {
        ok: false,
        status: 401,
        error: "session_mismatch",
        reason: "Bearer token sid does not match requested session ledger",
      };
    }

    return {
      ok: true,
      status: 200,
      found: true,
      sessionId: session.session_id,
      allowedOrigin: session.allowed_origin,
      maxCalls: session.max_calls,
      usedCalls: session.used_calls,
      remainingCalls: Math.max(0, session.max_calls - session.used_calls),
      ttlSec: session.ttl_sec,
      createdAt: session.created_at,
      expiresAt: session.expires_at,
      dpopJkt: this.readBoundJkt(),
      auditLog: this.readAuditRows(),
    };
  }

  async handleAlarm(nowSec = Math.floor(Date.now() / 1000)): Promise<{ cleanedUp: boolean }> {
    this.ensureSchema();
    const session = this.readSessionRow();
    if (!session || nowSec >= session.expires_at) {
      await this.storage.deleteAll();
      return { cleanedUp: true };
    }
    await this.storage.setAlarm((session.expires_at + SESSION_CLEANUP_GRACE_SEC) * 1000);
    return { cleanedUp: false };
  }
}

export class MintRateLimiterStore {
  private readonly storage: DurableStorageAdapter;
  private readonly maxMints: number;
  private readonly windowSec: number;
  private readonly globalMaxMints: number;
  private readonly globalWindowSec: number;

  constructor(
    storage: DurableStorageAdapter,
    options?: {
      maxMints?: number;
      windowSec?: number;
      globalMaxMints?: number;
      globalWindowSec?: number;
    },
  ) {
    this.storage = storage;
    this.maxMints = options?.maxMints ?? GLOBAL_MINT_MAX_CALLS;
    this.windowSec = options?.windowSec ?? GLOBAL_MINT_WINDOW_SEC;
    this.globalMaxMints = options?.globalMaxMints ?? GLOBAL_ANON_BUDGET_MAX_MINTS;
    this.globalWindowSec = options?.globalWindowSec ?? GLOBAL_ANON_BUDGET_WINDOW_SEC;
  }

  ensureSchema(): void {
    this.storage.sqlExec(`
      CREATE TABLE IF NOT EXISTS mint_window (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        window_start INTEGER NOT NULL,
        mint_count INTEGER NOT NULL DEFAULT 0,
        window_sec INTEGER NOT NULL,
        max_mints INTEGER NOT NULL,
        pow_required INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS pow_challenges (
        challenge_id TEXT PRIMARY KEY,
        nonce TEXT NOT NULL,
        difficulty_bits INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS mint_policy (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        hardened_caps INTEGER NOT NULL DEFAULT 0,
        dpop_required INTEGER NOT NULL DEFAULT 0,
        require_attestation INTEGER NOT NULL DEFAULT 0,
        require_fetch_metadata INTEGER NOT NULL DEFAULT 0,
        adaptive_pow INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS attestations (
        aid TEXT PRIMARY KEY,
        mode TEXT NOT NULL,
        issued_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS limiter_secret (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        attest_secret TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS global_budget (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        window_start INTEGER NOT NULL,
        mint_count INTEGER NOT NULL DEFAULT 0,
        window_sec INTEGER NOT NULL,
        max_mints INTEGER NOT NULL
      );
    `);
  }

  private ensureWindowRow(nowSec: number): MintWindowRow {
    this.ensureSchema();
    const existing = this.storage.sqlExec<MintWindowRow>(
      `SELECT window_start, mint_count, window_sec, max_mints, pow_required
       FROM mint_window WHERE id = 1`,
    );
    if (existing.length === 0) {
      this.storage.sqlExec(
        `INSERT INTO mint_window (id, window_start, mint_count, window_sec, max_mints, pow_required)
         VALUES (1, ?, 0, ?, ?, 0)`,
        nowSec,
        this.windowSec,
        this.maxMints,
      );
      return {
        window_start: nowSec,
        mint_count: 0,
        window_sec: this.windowSec,
        max_mints: this.maxMints,
        pow_required: 0,
      };
    }

    const row = existing[0];
    if (nowSec >= row.window_start + row.window_sec) {
      this.storage.sqlExec(
        `UPDATE mint_window
         SET window_start = ?, mint_count = 0, window_sec = ?, max_mints = ?
         WHERE id = 1`,
        nowSec,
        this.windowSec,
        this.maxMints,
      );
      return {
        window_start: nowSec,
        mint_count: 0,
        window_sec: this.windowSec,
        max_mints: this.maxMints,
        pow_required: row.pow_required,
      };
    }

    return row;
  }

  private readPolicyRow(): PolicyRow {
    const rows = this.storage.sqlExec<PolicyRow>(
      `SELECT hardened_caps, dpop_required, require_attestation, require_fetch_metadata, adaptive_pow
       FROM mint_policy WHERE id = 1`,
    );
    return rows.length > 0
      ? rows[0]
      : {
          hardened_caps: 0,
          dpop_required: 0,
          require_attestation: 0,
          require_fetch_metadata: 0,
          adaptive_pow: 0,
        };
  }

  private requiredDifficulty(row: MintWindowRow, policy: PolicyRow): number {
    return policy.adaptive_pow === 1 ? adaptivePowDifficulty(row.mint_count) : DEFAULT_POW_DIFFICULTY_BITS;
  }

  private formatStatus(row: MintWindowRow, policy: PolicyRow = this.readPolicyRow()): MintRateLimitStatus {
    return {
      mintCount: row.mint_count,
      maxMints: row.max_mints,
      remainingMints: Math.max(0, row.max_mints - row.mint_count),
      windowSec: row.window_sec,
      windowResetAt: row.window_start + row.window_sec,
      powRequired: row.pow_required === 1 || policy.adaptive_pow === 1,
      powDifficultyBits: this.requiredDifficulty(row, policy),
    };
  }

  private formatPolicy(row: MintWindowRow, policy: PolicyRow): MintPolicy {
    return {
      powRequired: row.pow_required === 1,
      adaptivePow: policy.adaptive_pow === 1,
      hardenedCaps: policy.hardened_caps === 1,
      dpopRequired: policy.dpop_required === 1,
      requireAttestation: policy.require_attestation === 1,
      requireFetchMetadata: policy.require_fetch_metadata === 1,
    };
  }

  getStatus(nowSec = Math.floor(Date.now() / 1000)): MintRateLimitStatus {
    const row = this.ensureWindowRow(nowSec);
    return this.formatStatus(row);
  }

  getPolicy(nowSec = Math.floor(Date.now() / 1000)): MintPolicy {
    const row = this.ensureWindowRow(nowSec);
    return this.formatPolicy(row, this.readPolicyRow());
  }

  setPowRequired(required: boolean, nowSec = Math.floor(Date.now() / 1000)): MintRateLimitStatus {
    return this.setPolicy({ powRequired: required }, nowSec).rateLimit;
  }

  /** Applies only the keys present in `update`; absent keys keep their stored value. */
  setPolicy(
    update: MintPolicyUpdate,
    nowSec = Math.floor(Date.now() / 1000),
  ): { policy: MintPolicy; rateLimit: MintRateLimitStatus } {
    const row = this.ensureWindowRow(nowSec);
    const current = this.readPolicyRow();
    const pick = (value: boolean | undefined, fallback: number): number =>
      typeof value === "boolean" ? (value ? 1 : 0) : fallback;

    const powFlag = pick(update.powRequired, row.pow_required);
    if (powFlag !== row.pow_required) {
      this.storage.sqlExec(`UPDATE mint_window SET pow_required = ? WHERE id = 1`, powFlag);
    }

    const next: PolicyRow = {
      hardened_caps: pick(update.hardenedCaps, current.hardened_caps),
      dpop_required: pick(update.dpopRequired, current.dpop_required),
      require_attestation: pick(update.requireAttestation, current.require_attestation),
      require_fetch_metadata: pick(update.requireFetchMetadata, current.require_fetch_metadata),
      adaptive_pow: pick(update.adaptivePow, current.adaptive_pow),
    };
    this.storage.sqlExec(
      `INSERT OR REPLACE INTO mint_policy (
         id, hardened_caps, dpop_required, require_attestation, require_fetch_metadata, adaptive_pow, updated_at
       ) VALUES (1, ?, ?, ?, ?, ?, ?)`,
      next.hardened_caps,
      next.dpop_required,
      next.require_attestation,
      next.require_fetch_metadata,
      next.adaptive_pow,
      nowSec,
    );

    const updatedRow = { ...row, pow_required: powFlag };
    return { policy: this.formatPolicy(updatedRow, next), rateLimit: this.formatStatus(updatedRow, next) };
  }

  async issueChallenge(
    difficultyBits = DEFAULT_POW_DIFFICULTY_BITS,
    nowSec = Math.floor(Date.now() / 1000),
  ): Promise<PowChallengeRecord> {
    const row = this.ensureWindowRow(nowSec);
    const policy = this.readPolicyRow();
    // Adaptive mode ignores the caller's requested difficulty and escalates with recent mint volume.
    const requested = policy.adaptive_pow === 1 ? this.requiredDifficulty(row, policy) : difficultyBits;
    const clampedDifficulty = Math.max(8, Math.min(20, Math.trunc(requested)));
    const challengeId = crypto.randomUUID();
    const nonceBytes = new Uint8Array(16);
    crypto.getRandomValues(nonceBytes);
    const nonce = Array.from(nonceBytes, (b) => b.toString(16).padStart(2, "0")).join("");
    const expiresAt = nowSec + POW_CHALLENGE_TTL_SEC;

    this.storage.sqlExec(`DELETE FROM pow_challenges WHERE expires_at <= ? OR used = 1`, nowSec);
    this.storage.sqlExec(
      `INSERT INTO pow_challenges (challenge_id, nonce, difficulty_bits, created_at, expires_at, used)
       VALUES (?, ?, ?, ?, ?, 0)`,
      challengeId,
      nonce,
      clampedDifficulty,
      nowSec,
      expiresAt,
    );

    await this.storage.setAlarm((expiresAt + 15) * 1000);

    return {
      challengeId,
      nonce,
      difficultyBits: clampedDifficulty,
      expiresAt,
    };
  }

  private getAttestSecret(): string {
    const rows = this.storage.sqlExec<{ attest_secret: string }>(
      `SELECT attest_secret FROM limiter_secret WHERE id = 1`,
    );
    if (rows.length > 0) {
      return rows[0].attest_secret;
    }
    const secret = generateEphemeralSecret();
    this.storage.sqlExec(`INSERT OR IGNORE INTO limiter_secret (id, attest_secret) VALUES (1, ?)`, secret);
    const reread = this.storage.sqlExec<{ attest_secret: string }>(
      `SELECT attest_secret FROM limiter_secret WHERE id = 1`,
    );
    return reread[0].attest_secret;
  }

  /**
   * Issues a single-use, HMAC-signed attestation token after the Worker has validated a browser
   * signal (Turnstile Siteverify in production, Fetch Metadata in demo mode). The HMAC secret stays
   * inside this Durable Object's SQLite storage; redemption marks the `aid` as used atomically.
   */
  async issueAttestation(input: {
    origin: string;
    mode: AttestationMode;
    nowSec?: number;
  }): Promise<AttestationRecord> {
    const nowSec = typeof input.nowSec === "number" ? input.nowSec : Math.floor(Date.now() / 1000);
    this.ensureSchema();
    const secret = this.getAttestSecret();
    const aid = crypto.randomUUID();
    const expiresAt = nowSec + ATTESTATION_TTL_SEC;
    this.storage.sqlExec(`DELETE FROM attestations WHERE expires_at <= ? OR used = 1`, nowSec);
    this.storage.sqlExec(
      `INSERT INTO attestations (aid, mode, issued_at, expires_at, used) VALUES (?, ?, ?, ?, 0)`,
      aid,
      input.mode,
      nowSec,
      expiresAt,
    );
    const token = await signAttestationToken(
      { v: 1, aid, org: input.origin, iat: nowSec, exp: expiresAt, mode: input.mode },
      secret,
    );
    await this.storage.setAlarm((expiresAt + 15) * 1000);
    return { token, aid, mode: input.mode, expiresAt };
  }

  async consumeMintSlot(input?: {
    nowSec?: number;
    pow?: { challengeId?: unknown; solution?: unknown } | null;
    forcePowCheck?: boolean;
    attestationToken?: unknown;
    requestOrigin?: string;
  }): Promise<ConsumeMintSlotResult> {
    const nowSec = typeof input?.nowSec === "number" ? input.nowSec : Math.floor(Date.now() / 1000);
    const row = this.ensureWindowRow(nowSec);
    const policy = this.readPolicyRow();
    const status = this.formatStatus(row, policy);

    let attestationVerified = false;
    let attestationMode: AttestationMode | undefined;

    if (policy.require_attestation === 1) {
      if (input?.attestationToken === undefined || input.attestationToken === null || input.attestationToken === "") {
        return {
          ok: false,
          status: 403,
          error: "attestation_required",
          reason:
            "Browser attestation gate is enabled. POST /api/session/attest first (Turnstile Siteverify in production) and submit attestation in the mint body.",
          rateLimit: status,
        };
      }
      const verified = await verifyAttestationToken({
        token: input.attestationToken,
        hmacSecret: this.getAttestSecret(),
        expectedOrigin: input.requestOrigin ?? "",
        nowSec,
      });
      if (!verified.ok) {
        return { ok: false, status: 403, error: verified.code, reason: verified.reason, rateLimit: status };
      }
      const redeemed = this.storage.sqlExec<{ aid: string }>(
        `UPDATE attestations SET used = 1
         WHERE aid = ? AND used = 0 AND expires_at > ?
         RETURNING aid`,
        verified.claims.aid,
        nowSec,
      );
      if (redeemed.length === 0) {
        const known = this.storage.sqlExec<AttestationRow>(
          `SELECT aid, expires_at, used FROM attestations WHERE aid = ?`,
          verified.claims.aid,
        );
        return {
          ok: false,
          status: 403,
          error: known.length > 0 && known[0].used === 1 ? "attestation_replayed" : "attestation_invalid",
          reason:
            known.length > 0 && known[0].used === 1
              ? "Attestation token was already redeemed; each attestation is single-use (Privacy Pass redemption semantics)"
              : "Attestation token id is unknown or already purged",
          rateLimit: status,
        };
      }
      attestationVerified = true;
      attestationMode = verified.claims.mode;
    }

    const mustCheckPow = row.pow_required === 1 || policy.adaptive_pow === 1 || input?.forcePowCheck === true;
    let powVerified = false;
    let powLeadingZeroBits: number | undefined;

    if (mustCheckPow) {
      const challengeId =
        input?.pow && typeof input.pow.challengeId === "string" ? input.pow.challengeId.trim() : "";
      const solution =
        input?.pow && typeof input.pow.solution === "string" ? input.pow.solution.trim() : "";

      if (!challengeId || !solution) {
        return {
          ok: false,
          status: 403,
          error: "pow_required",
          reason: `Proof-of-Work challenge gate is enabled for /api/session/mint (${status.powDifficultyBits} bits). Fetch /api/session/challenge and submit pow.{challengeId, solution}.`,
          rateLimit: status,
        };
      }

      const challengeRows = this.storage.sqlExec<PowChallengeRow>(
        `SELECT challenge_id, nonce, difficulty_bits, created_at, expires_at, used
         FROM pow_challenges
         WHERE challenge_id = ?`,
        challengeId,
      );

      if (challengeRows.length === 0) {
        return {
          ok: false,
          status: 403,
          error: "invalid_pow",
          reason: "Proof-of-Work challenge ID is unknown or already purged",
          rateLimit: status,
        };
      }

      const challenge = challengeRows[0];
      if (challenge.used === 1) {
        return {
          ok: false,
          status: 403,
          error: "pow_replayed",
          reason: "Proof-of-Work challenge was already redeemed for an earlier mint request",
          rateLimit: status,
        };
      }

      if (nowSec >= challenge.expires_at) {
        return {
          ok: false,
          status: 403,
          error: "pow_expired",
          reason: `Proof-of-Work challenge expired at ${challenge.expires_at}`,
          rateLimit: status,
        };
      }

      if (policy.adaptive_pow === 1 && challenge.difficulty_bits < status.powDifficultyBits) {
        return {
          ok: false,
          status: 403,
          error: "pow_insufficient_difficulty",
          reason: `Adaptive PoW escalated to ${status.powDifficultyBits} bits after ${row.mint_count} recent mints; challenge carried only ${challenge.difficulty_bits} bits`,
          rateLimit: status,
        };
      }

      const verified = await verifyPowSolution(challenge.nonce, solution, challenge.difficulty_bits);
      if (!verified.ok) {
        return {
          ok: false,
          status: 403,
          error: "invalid_pow",
          reason: `SHA-256 digest had ${verified.leadingZeroBits} leading zero bits; required ${challenge.difficulty_bits}`,
          rateLimit: status,
        };
      }

      const consumed = this.storage.sqlExec<{ challenge_id: string }>(
        `UPDATE pow_challenges
         SET used = 1
         WHERE challenge_id = ? AND used = 0
         RETURNING challenge_id`,
        challengeId,
      );
      if (consumed.length === 0) {
        return {
          ok: false,
          status: 403,
          error: "pow_replayed",
          reason: "Proof-of-Work challenge was consumed concurrently",
          rateLimit: status,
        };
      }

      powVerified = true;
      powLeadingZeroBits = verified.leadingZeroBits;
    }

    // Re-read after awaits to prevent concurrent window overrun.
    this.ensureWindowRow(nowSec);
    const updated = this.storage.sqlExec<MintWindowRow>(
      `UPDATE mint_window
       SET mint_count = mint_count + 1
       WHERE id = 1 AND mint_count < max_mints
       RETURNING window_start, mint_count, window_sec, max_mints, pow_required`,
    );

    if (updated.length === 0) {
      const latest = this.ensureWindowRow(nowSec);
      const retryAfterSec = Math.max(1, latest.window_start + latest.window_sec - nowSec);
      return {
        ok: false,
        status: 429,
        error: "mint_rate_limited",
        reason: `Per-bucket mint limit reached (${latest.mint_count}/${latest.max_mints} sessions per ${latest.window_sec}s window). Retry in ${retryAfterSec}s.`,
        retryAfterSec,
        rateLimit: this.formatStatus(latest, policy),
      };
    }

    const updatedRow = updated[0];
    await this.storage.setAlarm((updatedRow.window_start + updatedRow.window_sec + 30) * 1000);

    return {
      ok: true,
      status: 200,
      rateLimit: this.formatStatus(updatedRow, policy),
      powVerified,
      powLeadingZeroBits,
      attestationVerified,
      attestationMode,
    };
  }

  private ensureGlobalBudgetRow(nowSec: number): GlobalBudgetRow {
    this.ensureSchema();
    const rows = this.storage.sqlExec<GlobalBudgetRow>(
      `SELECT window_start, mint_count, window_sec, max_mints FROM global_budget WHERE id = 1`,
    );
    if (rows.length === 0 || nowSec >= rows[0].window_start + rows[0].window_sec) {
      this.storage.sqlExec(
        `INSERT OR REPLACE INTO global_budget (id, window_start, mint_count, window_sec, max_mints)
         VALUES (1, ?, 0, ?, ?)`,
        nowSec,
        this.globalWindowSec,
        this.globalMaxMints,
      );
      return {
        window_start: nowSec,
        mint_count: 0,
        window_sec: this.globalWindowSec,
        max_mints: this.globalMaxMints,
      };
    }
    return rows[0];
  }

  private formatGlobalBudget(row: GlobalBudgetRow): GlobalBudgetStatus {
    return {
      scope: "global:anonymous-budget",
      mintCount: row.mint_count,
      maxMints: row.max_mints,
      remainingMints: Math.max(0, row.max_mints - row.mint_count),
      windowSec: row.window_sec,
      windowResetAt: row.window_start + row.window_sec,
    };
  }

  getGlobalBudget(nowSec = Math.floor(Date.now() / 1000)): GlobalBudgetStatus {
    return this.formatGlobalBudget(this.ensureGlobalBudgetRow(nowSec));
  }

  /**
   * Spend circuit breaker: one counter shared by every Origin+IP bucket. Rotating IPs or forging
   * Origin does not create more budget, so worst-case anonymous spend per window is bounded by
   * `maxMints x maxCalls`, at the cost of denying real visitors once an attacker drains it.
   */
  async consumeGlobalBudget(nowSec = Math.floor(Date.now() / 1000)): Promise<ConsumeGlobalBudgetResult> {
    this.ensureGlobalBudgetRow(nowSec);
    const updated = this.storage.sqlExec<GlobalBudgetRow>(
      `UPDATE global_budget
       SET mint_count = mint_count + 1
       WHERE id = 1 AND mint_count < max_mints
       RETURNING window_start, mint_count, window_sec, max_mints`,
    );
    if (updated.length === 0) {
      const latest = this.ensureGlobalBudgetRow(nowSec);
      const retryAfterSec = Math.max(1, latest.window_start + latest.window_sec - nowSec);
      return {
        ok: false,
        status: 429,
        error: "global_budget_exhausted",
        reason: `Global anonymous budget exhausted (${latest.mint_count}/${latest.max_mints} mints across all IPs per ${latest.window_sec}s). Circuit breaker open for ${retryAfterSec}s.`,
        retryAfterSec,
        globalBudget: this.formatGlobalBudget(latest),
      };
    }
    const row = updated[0];
    await this.storage.setAlarm((row.window_start + row.window_sec + 30) * 1000);
    return { ok: true, status: 200, globalBudget: this.formatGlobalBudget(row) };
  }

  async handleAlarm(nowSec = Math.floor(Date.now() / 1000)): Promise<{ purgedChallenges: number; cleanedUpAll: boolean }> {
    this.ensureSchema();
    const expired = this.storage.sqlExec<{ challenge_id: string }>(
      `DELETE FROM pow_challenges WHERE expires_at <= ? OR used = 1 RETURNING challenge_id`,
      nowSec,
    );
    this.storage.sqlExec(`DELETE FROM attestations WHERE expires_at <= ? OR used = 1`, nowSec);

    const remainingChallenges = this.storage.sqlExec<{ challenge_id: string }>(
      `SELECT challenge_id FROM pow_challenges LIMIT 1`,
    );
    const remainingAttestations = this.storage.sqlExec<{ aid: string }>(`SELECT aid FROM attestations LIMIT 1`);
    const windows = this.storage.sqlExec<MintWindowRow>(
      `SELECT window_start, mint_count, window_sec, max_mints, pow_required FROM mint_window WHERE id = 1`,
    );
    const budgets = this.storage.sqlExec<GlobalBudgetRow>(
      `SELECT window_start, mint_count, window_sec, max_mints FROM global_budget WHERE id = 1`,
    );
    const policy = this.readPolicyRow();

    const windowExpired =
      windows.length === 0 || nowSec >= windows[0].window_start + windows[0].window_sec;
    const powDisabled = windows.length === 0 || windows[0].pow_required === 0;
    const policyDefault =
      policy.hardened_caps === 0 &&
      policy.dpop_required === 0 &&
      policy.require_attestation === 0 &&
      policy.require_fetch_metadata === 0 &&
      policy.adaptive_pow === 0;
    const budgetExpired = budgets.length === 0 || nowSec >= budgets[0].window_start + budgets[0].window_sec;

    if (
      windowExpired &&
      powDisabled &&
      policyDefault &&
      budgetExpired &&
      remainingChallenges.length === 0 &&
      remainingAttestations.length === 0
    ) {
      await this.storage.deleteAll();
      return { purgedChallenges: expired.length, cleanedUpAll: true };
    }

    return { purgedChallenges: expired.length, cleanedUpAll: false };
  }
}
