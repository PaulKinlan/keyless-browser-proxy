/**
 * Pure WebCrypto ephemeral token & origin-verification policy.
 * Zero Cloudflare-specific imports so the same code executes in Workers and Node 25 tests.
 */

export const DEFAULT_ALLOWED_ORIGINS: ReadonlyArray<string | RegExp> = [
  "https://keyless-browser-proxy.kinlan-test.workers.dev",
  "https://aifoc.us",
  /^https:\/\/[a-z0-9-]+\.aifoc\.us$/,
  /^http:\/\/localhost(?::\d{1,5})?$/,
  /^http:\/\/127\.0\.0\.1(?::\d{1,5})?$/,
];

export type AnalysisMode = "risk-audit" | "edge-architecture" | "token-summary";

export interface SessionTokenHeader {
  alg: "HS256";
  typ: "KBP+JWT";
}

export interface SessionTokenPayload {
  jti: string;
  sid: string;
  org: string;
  max: number;
  iat: number;
  exp: number;
}

export interface MintTokenParams {
  sessionId: string;
  origin: string;
  maxCalls: number;
  ttlSec: number;
  hmacSecret: string;
  nowSec?: number;
}

export interface MintedSessionToken {
  token: string;
  header: SessionTokenHeader;
  payload: SessionTokenPayload;
}

export interface VerifyTokenParams {
  token: string;
  expectedOrigin?: string;
  hmacSecret: string;
  nowSec?: number;
}

export type TokenErrorCode =
  | "malformed_token"
  | "invalid_signature"
  | "token_expired"
  | "token_not_yet_valid"
  | "origin_denied";

export interface PowVerificationResult {
  ok: boolean;
  leadingZeroBits: number;
  digestHex: string;
}

export interface PowSolution {
  solution: string;
  attempts: number;
  leadingZeroBits: number;
  digestHex: string;
}

export interface UpstreamHopProof {
  boundary: "worker-to-upstream";
  endpoint: string;
  injectedHeader: "X-Upstream-Secret";
  secretSha256Prefix: string;
  upstreamVerified: true;
  exposedToBrowser: false;
}

export const DEFAULT_POW_DIFFICULTY_BITS = 14;

export type TokenVerifyResult =
  | { ok: true; payload: SessionTokenPayload }
  | { ok: false; code: TokenErrorCode; reason: string; payload?: SessionTokenPayload };

export interface SyntheticAnalysis {
  mode: AnalysisMode;
  inputDigest: string;
  metrics: {
    charCount: number;
    wordCount: number;
    estimatedTokens: number;
  };
  detectedSignals: string[];
  summary: string;
  recommendations: string[];
  executionBoundary: "edge-proxy-synthetic-backend";
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const SESSION_ID_PATTERN = /^[a-zA-Z0-9_-]{8,64}$/;

export function isValidSessionId(sessionId: string | null | undefined): sessionId is string {
  return typeof sessionId === "string" && SESSION_ID_PATTERN.test(sessionId);
}

/**
 * Validates that an origin string is a canonical http/https origin matching the allowlist.
 */
export function isOriginAllowed(
  origin: string | null | undefined,
  allowlist: ReadonlyArray<string | RegExp> = DEFAULT_ALLOWED_ORIGINS,
): boolean {
  if (typeof origin !== "string" || origin.length === 0 || origin === "null") {
    return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return false;
  }

  // Require exact canonical origin string (no paths, trailing slashes, credentials, or query).
  if (parsed.origin !== origin) {
    return false;
  }

  for (const entry of allowlist) {
    if (typeof entry === "string") {
      if (entry === parsed.origin) {
        return true;
      }
    } else if (entry.test(parsed.origin)) {
      return true;
    }
  }

  return false;
}

export function normalizeCanonicalOrigin(origin: string | null | undefined): string | null {
  if (typeof origin !== "string" || origin.length === 0 || origin === "null") {
    return null;
  }
  try {
    const parsed = new URL(origin);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    if (parsed.origin !== origin) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

export function generateEphemeralSecret(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function base64UrlEncodeBytes(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlEncodeText(text: string): string {
  return base64UrlEncodeBytes(encoder.encode(text));
}

function base64UrlDecodeBytes(encoded: string): Uint8Array | null {
  if (typeof encoded !== "string" || encoded.length === 0 || !BASE64URL_PATTERN.test(encoded)) {
    return null;
  }
  const padLen = (4 - (encoded.length % 4)) % 4;
  const padded = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function base64UrlDecodeJson<T>(encoded: string): T | null {
  const bytes = base64UrlDecodeBytes(encoded);
  if (!bytes) {
    return null;
  }
  try {
    const text = decoder.decode(bytes);
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

async function importHmacKey(secret: string, usage: "sign" | "verify"): Promise<CryptoKey> {
  if (typeof secret !== "string" || secret.length < 16) {
    throw new Error("hmacSecret must be at least 16 characters");
  }
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    [usage],
  );
}

function isValidHeader(value: unknown): value is SessionTokenHeader {
  if (!value || typeof value !== "object") {
    return false;
  }
  const obj = value as Record<string, unknown>;
  return obj.alg === "HS256" && obj.typ === "KBP+JWT";
}

function isValidPayload(value: unknown): value is SessionTokenPayload {
  if (!value || typeof value !== "object") {
    return false;
  }
  const obj = value as Record<string, unknown>;
  return (
    typeof obj.jti === "string" &&
    obj.jti.length > 0 &&
    typeof obj.sid === "string" &&
    isValidSessionId(obj.sid) &&
    typeof obj.org === "string" &&
    obj.org.length > 0 &&
    typeof obj.max === "number" &&
    Number.isInteger(obj.max) &&
    obj.max >= 1 &&
    typeof obj.iat === "number" &&
    Number.isInteger(obj.iat) &&
    obj.iat >= 0 &&
    typeof obj.exp === "number" &&
    Number.isInteger(obj.exp) &&
    obj.exp > obj.iat
  );
}

/**
 * Extracts unverified token claims strictly for routing `sid` to the session's Durable Object.
 * Cryptographic integrity is verified afterward inside the Durable Object via `verifySessionToken`.
 */
export function parseUnverifiedTokenPayload(token: string): SessionTokenPayload | null {
  if (typeof token !== "string") {
    return null;
  }
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    return null;
  }
  const header = base64UrlDecodeJson<unknown>(parts[0]);
  if (!isValidHeader(header)) {
    return null;
  }
  const payload = base64UrlDecodeJson<unknown>(parts[1]);
  if (!isValidPayload(payload)) {
    return null;
  }
  return payload;
}

/**
 * Mints a compact HMAC-SHA256 signed capability token bound to a sessionId, origin, quota, and TTL.
 */
export async function mintSessionToken(params: MintTokenParams): Promise<MintedSessionToken> {
  const { sessionId, origin, maxCalls, ttlSec, hmacSecret, nowSec } = params;

  if (!isValidSessionId(sessionId)) {
    throw new Error("sessionId must be 8-64 alphanumeric/hyphen/underscore characters");
  }
  if (typeof origin !== "string" || origin.length === 0) {
    throw new Error("origin must be a non-empty canonical origin");
  }
  if (!Number.isInteger(maxCalls) || maxCalls < 1) {
    throw new Error("maxCalls must be a positive integer");
  }
  if (!Number.isInteger(ttlSec) || ttlSec < 1) {
    throw new Error("ttlSec must be a positive integer");
  }

  const iat = typeof nowSec === "number" ? Math.floor(nowSec) : Math.floor(Date.now() / 1000);
  const exp = iat + ttlSec;

  const header: SessionTokenHeader = {
    alg: "HS256",
    typ: "KBP+JWT",
  };

  const payload: SessionTokenPayload = {
    jti: crypto.randomUUID(),
    sid: sessionId,
    org: origin,
    max: maxCalls,
    iat,
    exp,
  };

  const signingInput = `${base64UrlEncodeText(JSON.stringify(header))}.${base64UrlEncodeText(JSON.stringify(payload))}`;
  const key = await importHmacKey(hmacSecret, "sign");
  const signatureBuffer = await crypto.subtle.sign("HMAC", key, encoder.encode(signingInput));
  const signatureB64 = base64UrlEncodeBytes(new Uint8Array(signatureBuffer));

  return {
    token: `${signingInput}.${signatureB64}`,
    header,
    payload,
  };
}

/**
 * Verifies token structure, HMAC-SHA256 signature, expiration, and bound origin.
 * HMAC verification executes over the raw signing input BEFORE header/payload JSON parsing
 * so forged or corrupted payloads always return `invalid_signature`.
 */
export async function verifySessionToken(params: VerifyTokenParams): Promise<TokenVerifyResult> {
  const { token, expectedOrigin, hmacSecret, nowSec } = params;

  if (typeof token !== "string") {
    return {
      ok: false,
      code: "malformed_token",
      reason: "Authorization token must be a string",
    };
  }

  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    return {
      ok: false,
      code: "malformed_token",
      reason: "Token must contain 3 base64url segments (header.payload.signature)",
    };
  }

  const [headerB64, payloadB64, signatureB64] = parts;

  const sigBytes = base64UrlDecodeBytes(signatureB64);
  if (!sigBytes || sigBytes.byteLength !== 32) {
    return {
      ok: false,
      code: "invalid_signature",
      reason: "HMAC-SHA256 signature length or encoding is invalid",
    };
  }

  const key = await importHmacKey(hmacSecret, "verify");
  const signingBytes = encoder.encode(`${headerB64}.${payloadB64}`);
  const sigValid = await crypto.subtle.verify("HMAC", key, sigBytes, signingBytes);

  if (!sigValid) {
    return {
      ok: false,
      code: "invalid_signature",
      reason: "HMAC-SHA256 signature verification failed",
    };
  }

  const header = base64UrlDecodeJson<unknown>(headerB64);
  if (!isValidHeader(header)) {
    return {
      ok: false,
      code: "malformed_token",
      reason: "Signed token header is invalid or uses unsupported alg/typ",
    };
  }

  const payload = base64UrlDecodeJson<unknown>(payloadB64);
  if (!isValidPayload(payload)) {
    return {
      ok: false,
      code: "malformed_token",
      reason: "Signed token payload claims are missing or invalid",
    };
  }

  const now = typeof nowSec === "number" ? Math.floor(nowSec) : Math.floor(Date.now() / 1000);
  if (now >= payload.exp) {
    return {
      ok: false,
      code: "token_expired",
      reason: `Token expired at ${payload.exp} (current unix time ${now})`,
      payload,
    };
  }

  if (payload.iat > now + 30) {
    return {
      ok: false,
      code: "token_not_yet_valid",
      reason: `Token issued-at (${payload.iat}) exceeds clock skew tolerance at ${now}`,
      payload,
    };
  }

  if (expectedOrigin !== undefined && payload.org !== expectedOrigin) {
    return {
      ok: false,
      code: "origin_denied",
      reason: `Token bound origin "${payload.org}" does not match request origin "${expectedOrigin}"`,
      payload,
    };
  }

  return { ok: true, payload };
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function countLeadingZeroBits(bytes: Uint8Array): number {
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
 * Verifies a SHA-256 Hashcash proof-of-work solution (`SHA-256("${nonce}:${solution}")`).
 */
export async function verifyPowSolution(
  nonce: string,
  solution: string,
  difficultyBits: number = DEFAULT_POW_DIFFICULTY_BITS,
): Promise<PowVerificationResult> {
  if (
    typeof nonce !== "string" ||
    nonce.length < 8 ||
    typeof solution !== "string" ||
    solution.length === 0 ||
    solution.length > 128
  ) {
    return { ok: false, leadingZeroBits: 0, digestHex: "" };
  }
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(`${nonce}:${solution}`)),
  );
  const leadingZeroBits = countLeadingZeroBits(digest);
  return {
    ok: leadingZeroBits >= difficultyBits,
    leadingZeroBits,
    digestHex: bytesToHex(digest),
  };
}

/**
 * Deterministic solver used in tests and reference clients for SHA-256 proof-of-work challenges.
 */
export async function solvePowChallenge(
  nonce: string,
  difficultyBits: number = DEFAULT_POW_DIFFICULTY_BITS,
  maxIterations = 500_000,
): Promise<PowSolution> {
  for (let i = 0; i < maxIterations; i++) {
    const solution = i.toString(36);
    const check = await verifyPowSolution(nonce, solution, difficultyBits);
    if (check.ok) {
      return {
        solution,
        attempts: i + 1,
        leadingZeroBits: check.leadingZeroBits,
        digestHex: check.digestHex,
      };
    }
  }
  throw new Error(`Failed to solve ${difficultyBits}-bit PoW within ${maxIterations} iterations`);
}

export async function sha256HexPrefix(input: string, length = 12): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(input)));
  return bytesToHex(digest).slice(0, length);
}

/**
 * Constant-time comparison of an upstream secret header using WebCrypto HMAC verification.
 */
export async function verifyUpstreamSecret(
  provided: string | null,
  expected: string,
): Promise<{ ok: boolean; secretSha256Prefix: string }> {
  const secretSha256Prefix = await sha256HexPrefix(expected, 12);
  if (typeof provided !== "string" || provided.length === 0) {
    return { ok: false, secretSha256Prefix };
  }
  const compareKeyBytes = encoder.encode("keyless-browser-proxy:upstream-secret-compare:v1");
  const hmacKey = await crypto.subtle.importKey(
    "raw",
    compareKeyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
  const expectedMac = new Uint8Array(
    await crypto.subtle.sign("HMAC", hmacKey, encoder.encode(expected)),
  );
  const ok = await crypto.subtle.verify("HMAC", hmacKey, expectedMac, encoder.encode(provided));
  return { ok, secretSha256Prefix };
}

/**
 * Protected internal upstream handler that requires the Worker-only `X-Upstream-Secret` header.
 * Proves upstream authentication occurs strictly on the Worker-to-upstream hop and never in the browser.
 */
export async function executeProtectedUpstreamInference(
  upstreamRequest: Request,
  expectedSecret: string,
): Promise<
  | { ok: true; status: 200; analysis: SyntheticAnalysis; upstreamHop: UpstreamHopProof }
  | { ok: false; status: 403 | 400; error: string; reason: string }
> {
  const providedSecret = upstreamRequest.headers.get("X-Upstream-Secret");
  if (!providedSecret) {
    return {
      ok: false,
      status: 403,
      error: "upstream_secret_required",
      reason:
        "Upstream rejected request: missing Worker-injected X-Upstream-Secret header. Direct browser calls cannot access this boundary.",
    };
  }

  const secretCheck = await verifyUpstreamSecret(providedSecret, expectedSecret);
  if (!secretCheck.ok) {
    return {
      ok: false,
      status: 403,
      error: "upstream_secret_invalid",
      reason: "Upstream rejected request: X-Upstream-Secret did not match the server-held credential.",
    };
  }

  let body: { prompt?: unknown; mode?: unknown };
  try {
    body = (await upstreamRequest.json()) as { prompt?: unknown; mode?: unknown };
  } catch {
    return {
      ok: false,
      status: 400,
      error: "invalid_upstream_payload",
      reason: "Upstream payload must be valid JSON",
    };
  }

  const prompt = typeof body.prompt === "string" ? body.prompt : "";
  const mode: AnalysisMode =
    body.mode === "edge-architecture" || body.mode === "token-summary" ? body.mode : "risk-audit";
  const analysis = generateSyntheticAnalysis(prompt, mode);

  return {
    ok: true,
    status: 200,
    analysis,
    upstreamHop: {
      boundary: "worker-to-upstream",
      endpoint: new URL(upstreamRequest.url).pathname,
      injectedHeader: "X-Upstream-Secret",
      secretSha256Prefix: secretCheck.secretSha256Prefix,
      upstreamVerified: true,
      exposedToBrowser: false,
    },
  };
}

function fnv1aHex(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

const SIGNAL_MATCHERS: ReadonlyArray<{ id: string; pattern: RegExp }> = [
  { id: "static-key-risk", pattern: /\b(api[_ -]?key|secret|sk-|aiza|bearer\s+key|hardcoded)\b/i },
  { id: "browser-storage-exposure", pattern: /\b(localstorage|sessionstorage|indexeddb|bundle|client-side|devtools)\b/i },
  { id: "origin-binding", pattern: /\b(origin|cors|referer|csrf|frame-ancestors|csp)\b/i },
  { id: "quota-rate-limit", pattern: /\b(quota|rate[- ]?limit|429|billing|budget|cap|ledger)\b/i },
  { id: "on-device-offload", pattern: /\b(on-device|webgpu|prompt api|local model|wasm|offline)\b/i },
  { id: "ephemeral-token", pattern: /\b(ephemeral|ttl|hmac|jwt|short-lived|mint)\b/i },
];

/**
 * Produces deterministic synthetic inference output behind the Worker + DO gate.
 * No external provider keys are present in the browser or Worker bundle.
 */
export function generateSyntheticAnalysis(
  prompt: string,
  mode: AnalysisMode = "risk-audit",
): SyntheticAnalysis {
  const normalizedPrompt = typeof prompt === "string" ? prompt.trim().slice(0, 2000) : "";
  const validMode: AnalysisMode =
    mode === "edge-architecture" || mode === "token-summary" ? mode : "risk-audit";

  const words = normalizedPrompt.length === 0 ? [] : normalizedPrompt.split(/\s+/);
  const charCount = normalizedPrompt.length;
  const wordCount = words.length;
  const estimatedTokens = wordCount === 0 ? 0 : Math.ceil(wordCount * 1.35);

  const detectedSignals = SIGNAL_MATCHERS.filter((m) => m.pattern.test(normalizedPrompt)).map(
    (m) => m.id,
  );
  if (detectedSignals.length === 0) {
    detectedSignals.push("general-proxy-workload");
  }

  const inputDigest = fnv1aHex(`${validMode}:${normalizedPrompt}`);

  if (validMode === "edge-architecture") {
    return {
      mode: validMode,
      inputDigest,
      metrics: { charCount, wordCount, estimatedTokens },
      detectedSignals,
      summary:
        `Edge boundary check [${inputDigest}]: route ${estimatedTokens} estimated tokens through ` +
        `origin-gated minting -> HMAC-SHA256 verification -> Durable Object SQLite quota decrement ` +
        `before touching any private upstream secret.`,
      recommendations: [
        "Hold long-lived upstream provider credentials exclusively in Worker environment secrets, never in public/ JS.",
        "Bind each ephemeral session token to the verified Origin header and cap call volume in a per-session Durable Object.",
        "Offload deterministic or low-sensitivity preprocessing to on-device browser APIs when available to reduce proxy calls.",
      ],
      executionBoundary: "edge-proxy-synthetic-backend",
    };
  }

  if (validMode === "token-summary") {
    return {
      mode: validMode,
      inputDigest,
      metrics: { charCount, wordCount, estimatedTokens },
      detectedSignals,
      summary:
        `Capability payload digest [${inputDigest}]: ${wordCount} words (${estimatedTokens} est. tokens) ` +
        `evaluated under short-TTL HS256 enforcement; detected signals: ${detectedSignals.join(", ")}.`,
      recommendations: [
        "Keep token TTL under 180 seconds so captured bearer strings expire rapidly.",
        "Enforce atomic SQLite conditional UPDATE (used_calls < max_calls) inside QuotaLedger to block parallel race bursts.",
        "Emit Content-Security-Policy frame-ancestors and Cache-Control: no-store on token and ledger responses.",
      ],
      executionBoundary: "edge-proxy-synthetic-backend",
    };
  }

  return {
    mode: "risk-audit",
    inputDigest,
    metrics: { charCount, wordCount, estimatedTokens },
    detectedSignals,
    summary:
      `Keyless audit [${inputDigest}]: analyzed ${wordCount} words (${charCount} chars). ` +
      `Matched risk/control signals: ${detectedSignals.join(", ")}. Browser remains zero-secret; ` +
      `downstream execution authorized solely by verified ephemeral token and remaining DO quota.`,
    recommendations: [
      detectedSignals.includes("static-key-risk") || detectedSignals.includes("browser-storage-exposure")
        ? "Remove static provider keys from client bundles and browser storage immediately; issue short-TTL session capabilities instead."
        : "Maintain zero static API keys in client assets and verify Origin + HMAC claims on every proxy invocation.",
      "Reject mismatched Origin headers with HTTP 403 before downstream dispatch to prevent cross-site token replay.",
      "Apply per-session maxCalls caps in SQLite Durable Object storage so compromised sessions fail closed with HTTP 429.",
    ],
    executionBoundary: "edge-proxy-synthetic-backend",
  };
}
