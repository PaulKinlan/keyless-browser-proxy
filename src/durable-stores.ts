import {
  DEFAULT_POW_DIFFICULTY_BITS,
  generateEphemeralSecret,
  mintSessionToken,
  verifyPowSolution,
  verifySessionToken,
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

export interface MintRateLimitStatus {
  mintCount: number;
  maxMints: number;
  remainingMints: number;
  windowSec: number;
  windowResetAt: number;
  powRequired: boolean;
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
    }
  | {
      ok: false;
      status: 403 | 429;
      error: "pow_required" | "invalid_pow" | "pow_expired" | "pow_replayed" | "mint_rate_limited";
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
    `);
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
  }): Promise<MintSessionResult> {
    this.ensureSchema();
    const hmacSecret = generateEphemeralSecret();
    const nowSec = typeof input.nowSec === "number" ? input.nowSec : Math.floor(Date.now() / 1000);
    const minted = await mintSessionToken({
      sessionId: input.sessionId,
      origin: input.tokenOrigin,
      maxCalls: input.maxCalls,
      ttlSec: input.ttlSec,
      hmacSecret,
      nowSec,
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

    const mismatchDemo = input.tokenOrigin !== input.requestOrigin;
    const detail = mismatchDemo
      ? `Minted ${input.maxCalls}-call token bound to ${input.tokenOrigin} (mismatch demo from ${input.requestOrigin})`
      : `Minted ${input.maxCalls}-call token (${input.ttlSec}s TTL) bound to ${input.tokenOrigin}`;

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
      auditLog: this.readAuditRows(),
    };
  }

  async authorizeAndConsume(input: {
    token: string;
    requestOrigin: string;
    mode: string;
    nowSec?: number;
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
      `Mode=${input.mode}; calls=${quota.usedCalls}/${quota.maxCalls}; dispatched to upstream with server secret`,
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

  constructor(
    storage: DurableStorageAdapter,
    options?: { maxMints?: number; windowSec?: number },
  ) {
    this.storage = storage;
    this.maxMints = options?.maxMints ?? GLOBAL_MINT_MAX_CALLS;
    this.windowSec = options?.windowSec ?? GLOBAL_MINT_WINDOW_SEC;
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

  private formatStatus(row: MintWindowRow): MintRateLimitStatus {
    return {
      mintCount: row.mint_count,
      maxMints: row.max_mints,
      remainingMints: Math.max(0, row.max_mints - row.mint_count),
      windowSec: row.window_sec,
      windowResetAt: row.window_start + row.window_sec,
      powRequired: row.pow_required === 1,
    };
  }

  getStatus(nowSec = Math.floor(Date.now() / 1000)): MintRateLimitStatus {
    const row = this.ensureWindowRow(nowSec);
    return this.formatStatus(row);
  }

  setPowRequired(required: boolean, nowSec = Math.floor(Date.now() / 1000)): MintRateLimitStatus {
    const row = this.ensureWindowRow(nowSec);
    const flag = required ? 1 : 0;
    this.storage.sqlExec(`UPDATE mint_window SET pow_required = ? WHERE id = 1`, flag);
    return this.formatStatus({ ...row, pow_required: flag });
  }

  async issueChallenge(
    difficultyBits = DEFAULT_POW_DIFFICULTY_BITS,
    nowSec = Math.floor(Date.now() / 1000),
  ): Promise<PowChallengeRecord> {
    this.ensureWindowRow(nowSec);
    const clampedDifficulty = Math.max(8, Math.min(20, Math.trunc(difficultyBits)));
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

  async consumeMintSlot(input?: {
    nowSec?: number;
    pow?: { challengeId?: unknown; solution?: unknown } | null;
    forcePowCheck?: boolean;
  }): Promise<ConsumeMintSlotResult> {
    const nowSec = typeof input?.nowSec === "number" ? input.nowSec : Math.floor(Date.now() / 1000);
    const row = this.ensureWindowRow(nowSec);
    const status = this.formatStatus(row);

    const mustCheckPow = row.pow_required === 1 || input?.forcePowCheck === true;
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
          reason:
            "Proof-of-Work challenge gate is enabled for /api/session/mint. Fetch /api/session/challenge and submit pow.{challengeId, solution}.",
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

    // Re-read after await verifyPowSolution to prevent concurrent window overrun.
    const currentRow = this.ensureWindowRow(nowSec);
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
        reason: `Global mint limit reached (${latest.mint_count}/${latest.max_mints} sessions per ${latest.window_sec}s window). Retry in ${retryAfterSec}s.`,
        retryAfterSec,
        rateLimit: this.formatStatus(latest),
      };
    }

    const updatedRow = updated[0];
    await this.storage.setAlarm((updatedRow.window_start + updatedRow.window_sec + 30) * 1000);

    return {
      ok: true,
      status: 200,
      rateLimit: this.formatStatus(updatedRow),
      powVerified,
      powLeadingZeroBits,
    };
  }

  async handleAlarm(nowSec = Math.floor(Date.now() / 1000)): Promise<{ purgedChallenges: number; cleanedUpAll: boolean }> {
    this.ensureSchema();
    const expired = this.storage.sqlExec<{ challenge_id: string }>(
      `DELETE FROM pow_challenges WHERE expires_at <= ? OR used = 1 RETURNING challenge_id`,
      nowSec,
    );

    const remainingChallenges = this.storage.sqlExec<{ challenge_id: string }>(
      `SELECT challenge_id FROM pow_challenges LIMIT 1`,
    );
    const windows = this.storage.sqlExec<MintWindowRow>(
      `SELECT window_start, mint_count, window_sec, max_mints, pow_required FROM mint_window WHERE id = 1`,
    );

    const windowExpired =
      windows.length === 0 || nowSec >= windows[0].window_start + windows[0].window_sec;
    const powDisabled = windows.length === 0 || windows[0].pow_required === 0;

    if (windowExpired && powDisabled && remainingChallenges.length === 0) {
      await this.storage.deleteAll();
      return { purgedChallenges: expired.length, cleanedUpAll: true };
    }

    return { purgedChallenges: expired.length, cleanedUpAll: false };
  }
}
