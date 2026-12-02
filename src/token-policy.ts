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
  /** RFC 9449 §6 confirmation claim: SHA-256 JWK thumbprint of the DPoP public key the session is bound to. */
  cnf?: { jkt: string };
}

export interface MintTokenParams {
  sessionId: string;
  origin: string;
  maxCalls: number;
  ttlSec: number;
  hmacSecret: string;
  nowSec?: number;
  dpopJkt?: string | null;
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
  if (obj.cnf !== undefined) {
    const cnf = obj.cnf as Record<string, unknown> | null;
    if (
      !cnf ||
      typeof cnf !== "object" ||
      typeof cnf.jkt !== "string" ||
      !/^[A-Za-z0-9_-]{43}$/.test(cnf.jkt)
    ) {
      return false;
    }
  }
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
  const { sessionId, origin, maxCalls, ttlSec, hmacSecret, nowSec, dpopJkt } = params;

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
  if (typeof dpopJkt === "string" && dpopJkt.length > 0) {
    payload.cnf = { jkt: dpopJkt };
  }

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

/* -------------------------------------------------------------------------------------------
 * Adaptive Proof-of-Work difficulty
 * ----------------------------------------------------------------------------------------- */

export const ADAPTIVE_POW_TIERS: ReadonlyArray<{ minRecentMints: number; bits: number }> = [
  { minRecentMints: 0, bits: 14 },
  { minRecentMints: 2, bits: 16 },
  { minRecentMints: 4, bits: 18 },
];

/**
 * Maps the number of mints already granted in the current window to a SHA-256 difficulty.
 * Each +2 bits multiplies expected client hashing work by 4 (14 bits ≈ 16k hashes, 18 bits ≈ 262k).
 */
export function adaptivePowDifficulty(recentMints: number): number {
  let bits = ADAPTIVE_POW_TIERS[0].bits;
  for (const tier of ADAPTIVE_POW_TIERS) {
    if (recentMints >= tier.minRecentMints) {
      bits = tier.bits;
    }
  }
  return bits;
}

/* -------------------------------------------------------------------------------------------
 * RFC 9449 DPoP (Demonstrating Proof of Possession) with ES256 / P-256 keys
 * ----------------------------------------------------------------------------------------- */

export interface EcPublicJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
}

export interface DpopProofHeader {
  typ: "dpop+jwt";
  alg: "ES256";
  jwk: EcPublicJwk;
}

export interface DpopProofPayload {
  jti: string;
  htm: string;
  htu: string;
  iat: number;
  ath?: string;
}

export type DpopErrorCode = "dpop_invalid" | "dpop_ath_mismatch";

export type DpopVerifyResult =
  | {
      ok: true;
      jkt: string;
      jti: string;
      iat: number;
      header: DpopProofHeader;
      payload: DpopProofPayload;
    }
  | { ok: false; code: DpopErrorCode; reason: string };

export interface VerifyDpopParams {
  proofJwt: string | null | undefined;
  expectedMethod: string;
  expectedUrl: string;
  /** When present, the proof MUST carry `ath` = base64url(SHA-256(ASCII(access token))) (RFC 9449 §4.3). */
  expectedAccessToken?: string;
  nowSec?: number;
  maxAgeSec?: number;
  maxFutureSkewSec?: number;
}

export const DPOP_MAX_AGE_SEC = 60;
export const DPOP_MAX_FUTURE_SKEW_SEC = 10;
const DPOP_MAX_PROOF_LENGTH = 4096;
const P256_COORD_PATTERN = /^[A-Za-z0-9_-]{43}$/;

function isEcPublicJwk(value: unknown): value is EcPublicJwk {
  if (!value || typeof value !== "object") {
    return false;
  }
  const jwk = value as Record<string, unknown>;
  // A DPoP header MUST NOT contain a private key (RFC 9449 §4.2), so reject any `d` member.
  if ("d" in jwk) {
    return false;
  }
  return (
    jwk.kty === "EC" &&
    jwk.crv === "P-256" &&
    typeof jwk.x === "string" &&
    typeof jwk.y === "string" &&
    P256_COORD_PATTERN.test(jwk.x) &&
    P256_COORD_PATTERN.test(jwk.y)
  );
}

/**
 * RFC 7638 JWK thumbprint for an EC P-256 public key: SHA-256 over the required members
 * (`crv`, `kty`, `x`, `y`) serialized in lexicographic order with no whitespace, base64url-encoded.
 */
export async function computeEcJwkThumbprint(jwk: EcPublicJwk): Promise<string> {
  if (!isEcPublicJwk(jwk)) {
    throw new Error("computeEcJwkThumbprint requires an EC P-256 public JWK");
  }
  const canonical = `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}","y":"${jwk.y}"}`;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(canonical)));
  return base64UrlEncodeBytes(digest);
}

/** RFC 9449 §4.2 `ath`: base64url(SHA-256(ASCII access token)). */
export async function computeAccessTokenHash(accessToken: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(accessToken)));
  return base64UrlEncodeBytes(digest);
}

/** RFC 9449 §4.3 check 9: `htu` is compared without query and fragment components. */
export function normalizeHtu(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return null;
  }
}

function dpopFail(code: DpopErrorCode, reason: string): DpopVerifyResult {
  return { ok: false, code, reason };
}

/**
 * Verifies an RFC 9449 DPoP proof JWT signed with ES256 (ECDSA P-256 / SHA-256).
 * Checks: compact JWS shape, `typ: dpop+jwt`, `alg: ES256`, embedded public P-256 `jwk`
 * (no private members), ECDSA signature over the signing input, `jti`, `htm`, `htu`,
 * a fresh `iat` window, and `ath` when an access token is presented.
 * Replay detection (`jti` single use) is enforced by the caller in Durable Object SQLite.
 */
export async function verifyDpopProof(params: VerifyDpopParams): Promise<DpopVerifyResult> {
  const { proofJwt, expectedMethod, expectedUrl, expectedAccessToken } = params;
  const now = typeof params.nowSec === "number" ? Math.floor(params.nowSec) : Math.floor(Date.now() / 1000);
  const maxAge = params.maxAgeSec ?? DPOP_MAX_AGE_SEC;
  const maxSkew = params.maxFutureSkewSec ?? DPOP_MAX_FUTURE_SKEW_SEC;

  if (typeof proofJwt !== "string" || proofJwt.length === 0) {
    return dpopFail("dpop_invalid", "DPoP header is empty");
  }
  if (proofJwt.length > DPOP_MAX_PROOF_LENGTH) {
    return dpopFail("dpop_invalid", "DPoP proof exceeds 4 KB");
  }
  const parts = proofJwt.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    return dpopFail("dpop_invalid", "DPoP proof must be a compact JWS (header.payload.signature)");
  }
  const [headerB64, payloadB64, signatureB64] = parts;

  const header = base64UrlDecodeJson<Record<string, unknown>>(headerB64);
  if (!header || typeof header !== "object") {
    return dpopFail("dpop_invalid", "DPoP header segment is not valid base64url JSON");
  }
  if (header.typ !== "dpop+jwt") {
    return dpopFail("dpop_invalid", `DPoP typ must be "dpop+jwt" (received ${JSON.stringify(header.typ)})`);
  }
  if (header.alg !== "ES256") {
    return dpopFail("dpop_invalid", `DPoP alg must be "ES256" (received ${JSON.stringify(header.alg)})`);
  }
  if (!isEcPublicJwk(header.jwk)) {
    return dpopFail("dpop_invalid", "DPoP jwk must be a public EC P-256 key without private members");
  }
  const jwk = header.jwk;

  const sigBytes = base64UrlDecodeBytes(signatureB64);
  if (!sigBytes || sigBytes.byteLength !== 64) {
    return dpopFail("dpop_invalid", "ES256 signature must be 64 bytes (raw r||s)");
  }

  let publicKey: CryptoKey;
  try {
    publicKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  } catch {
    return dpopFail("dpop_invalid", "DPoP jwk is not a valid P-256 curve point");
  }

  const sigValid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    sigBytes,
    encoder.encode(`${headerB64}.${payloadB64}`),
  );
  if (!sigValid) {
    return dpopFail("dpop_invalid", "DPoP ECDSA P-256 signature verification failed");
  }

  const payload = base64UrlDecodeJson<Record<string, unknown>>(payloadB64);
  if (!payload || typeof payload !== "object") {
    return dpopFail("dpop_invalid", "DPoP payload segment is not valid base64url JSON");
  }
  if (typeof payload.jti !== "string" || payload.jti.length < 8 || payload.jti.length > 128) {
    return dpopFail("dpop_invalid", "DPoP jti must be an 8-128 character string");
  }
  if (typeof payload.htm !== "string" || payload.htm !== expectedMethod.toUpperCase()) {
    return dpopFail("dpop_invalid", `DPoP htm ${JSON.stringify(payload.htm)} does not match ${expectedMethod.toUpperCase()}`);
  }
  const expectedHtu = normalizeHtu(expectedUrl);
  const proofHtu = typeof payload.htu === "string" ? normalizeHtu(payload.htu) : null;
  if (!expectedHtu || !proofHtu || proofHtu !== expectedHtu) {
    return dpopFail("dpop_invalid", `DPoP htu ${JSON.stringify(payload.htu)} does not match ${expectedHtu ?? "request URL"}`);
  }
  if (typeof payload.iat !== "number" || !Number.isInteger(payload.iat)) {
    return dpopFail("dpop_invalid", "DPoP iat must be an integer unix timestamp");
  }
  if (payload.iat < now - maxAge) {
    return dpopFail("dpop_invalid", `DPoP proof is stale (iat ${payload.iat}, now ${now}, max age ${maxAge}s)`);
  }
  if (payload.iat > now + maxSkew) {
    return dpopFail("dpop_invalid", `DPoP iat ${payload.iat} is in the future beyond ${maxSkew}s skew`);
  }

  if (expectedAccessToken !== undefined) {
    const expectedAth = await computeAccessTokenHash(expectedAccessToken);
    if (typeof payload.ath !== "string" || payload.ath !== expectedAth) {
      return dpopFail(
        "dpop_ath_mismatch",
        "DPoP ath does not equal base64url(SHA-256(access token)); proof was not created for this token",
      );
    }
  }

  const jkt = await computeEcJwkThumbprint(jwk);
  const typedPayload: DpopProofPayload = {
    jti: payload.jti,
    htm: payload.htm,
    htu: payload.htu as string,
    iat: payload.iat,
  };
  if (typeof payload.ath === "string") {
    typedPayload.ath = payload.ath;
  }

  return {
    ok: true,
    jkt,
    jti: payload.jti,
    iat: payload.iat,
    header: { typ: "dpop+jwt", alg: "ES256", jwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y } },
    payload: typedPayload,
  };
}

/**
 * Creates an ES256 DPoP proof. Used by tests and by the server-side `curl` spoof simulator to
 * model an attacker signing with their own key. Browsers build the same structure in public/app.js
 * with a non-extractable private key.
 */
export async function createDpopProof(params: {
  privateKey: CryptoKey;
  publicJwk: EcPublicJwk;
  htm: string;
  htu: string;
  accessToken?: string;
  nowSec?: number;
  jti?: string;
}): Promise<string> {
  const header: DpopProofHeader = {
    typ: "dpop+jwt",
    alg: "ES256",
    jwk: { kty: "EC", crv: "P-256", x: params.publicJwk.x, y: params.publicJwk.y },
  };
  const payload: DpopProofPayload = {
    jti: params.jti ?? crypto.randomUUID(),
    htm: params.htm.toUpperCase(),
    htu: params.htu,
    iat: typeof params.nowSec === "number" ? Math.floor(params.nowSec) : Math.floor(Date.now() / 1000),
  };
  if (typeof params.accessToken === "string") {
    payload.ath = await computeAccessTokenHash(params.accessToken);
  }
  const signingInput = `${base64UrlEncodeText(JSON.stringify(header))}.${base64UrlEncodeText(JSON.stringify(payload))}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      params.privateKey,
      encoder.encode(signingInput),
    ),
  );
  return `${signingInput}.${base64UrlEncodeBytes(sig)}`;
}

/** Generates a P-256 DPoP key pair whose private key is non-extractable. */
export async function generateDpopKeyPair(): Promise<{ privateKey: CryptoKey; publicJwk: EcPublicJwk }> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const exported = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  if (typeof exported.x !== "string" || typeof exported.y !== "string") {
    throw new Error("Failed to export P-256 public JWK");
  }
  return { privateKey: pair.privateKey, publicJwk: { kty: "EC", crv: "P-256", x: exported.x, y: exported.y } };
}

/* -------------------------------------------------------------------------------------------
 * Single-use browser attestation tokens (Turnstile Siteverify / Privacy Pass redemption contract)
 * ----------------------------------------------------------------------------------------- */

export type AttestationMode = "turnstile-siteverify" | "fetch-metadata-demo";

export interface AttestationClaims {
  v: 1;
  aid: string;
  org: string;
  iat: number;
  exp: number;
  mode: AttestationMode;
}

export type AttestationVerifyResult =
  | { ok: true; claims: AttestationClaims }
  | { ok: false; code: "attestation_invalid" | "attestation_expired"; reason: string };

/** Signs `base64url(claims).base64url(HMAC-SHA256)`; the redeeming Durable Object enforces single use. */
export async function signAttestationToken(claims: AttestationClaims, hmacSecret: string): Promise<string> {
  const body = base64UrlEncodeText(JSON.stringify(claims));
  const key = await importHmacKey(hmacSecret, "sign");
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(`kbp-attest.${body}`)));
  return `${body}.${base64UrlEncodeBytes(sig)}`;
}

export async function verifyAttestationToken(params: {
  token: unknown;
  hmacSecret: string;
  expectedOrigin: string;
  nowSec?: number;
}): Promise<AttestationVerifyResult> {
  const { token, hmacSecret, expectedOrigin } = params;
  if (typeof token !== "string" || token.length === 0 || token.length > 2048) {
    return { ok: false, code: "attestation_invalid", reason: "Attestation token missing or oversized" };
  }
  const parts = token.split(".");
  if (parts.length !== 2) {
    return { ok: false, code: "attestation_invalid", reason: "Attestation token must have 2 segments" };
  }
  const sigBytes = base64UrlDecodeBytes(parts[1]);
  if (!sigBytes || sigBytes.byteLength !== 32) {
    return { ok: false, code: "attestation_invalid", reason: "Attestation HMAC encoding is invalid" };
  }
  const key = await importHmacKey(hmacSecret, "verify");
  const valid = await crypto.subtle.verify("HMAC", key, sigBytes, encoder.encode(`kbp-attest.${parts[0]}`));
  if (!valid) {
    return { ok: false, code: "attestation_invalid", reason: "Attestation HMAC-SHA256 verification failed" };
  }
  const claims = base64UrlDecodeJson<AttestationClaims>(parts[0]);
  if (
    !claims ||
    claims.v !== 1 ||
    typeof claims.aid !== "string" ||
    typeof claims.org !== "string" ||
    typeof claims.iat !== "number" ||
    typeof claims.exp !== "number" ||
    (claims.mode !== "turnstile-siteverify" && claims.mode !== "fetch-metadata-demo")
  ) {
    return { ok: false, code: "attestation_invalid", reason: "Attestation claims are malformed" };
  }
  if (claims.org !== expectedOrigin) {
    return {
      ok: false,
      code: "attestation_invalid",
      reason: `Attestation issued to ${claims.org} cannot be redeemed by ${expectedOrigin}`,
    };
  }
  const now = typeof params.nowSec === "number" ? Math.floor(params.nowSec) : Math.floor(Date.now() / 1000);
  if (now >= claims.exp) {
    return { ok: false, code: "attestation_expired", reason: `Attestation expired at ${claims.exp}` };
  }
  return { ok: true, claims };
}

/* -------------------------------------------------------------------------------------------
 * Fetch Metadata request-header gate (defense in depth, NOT spoof-proof against curl)
 * ----------------------------------------------------------------------------------------- */

export type FetchMetadataResult =
  | { ok: true; site: string; mode: string }
  | { ok: false; reason: string; site: string | null; mode: string | null };

/**
 * Accepts `Sec-Fetch-Site: same-origin`, or `same-site`/`cross-site` only when the caller's
 * Origin is allowlisted (trusted aifoc.us iframe/host pages), plus `Sec-Fetch-Mode: cors`.
 * Browsers set Sec-Fetch-* and page JavaScript cannot override them (forbidden `Sec-` prefix),
 * but `curl -H "Sec-Fetch-Site: same-origin"` can, so this only filters naive scripts.
 */
export function evaluateFetchMetadata(input: {
  secFetchSite: string | null;
  secFetchMode: string | null;
  requestOrigin: string | null;
  serviceOrigin: string;
  allowlist?: ReadonlyArray<string | RegExp>;
}): FetchMetadataResult {
  const site = input.secFetchSite?.trim().toLowerCase() || null;
  const mode = input.secFetchMode?.trim().toLowerCase() || null;
  if (!site || !mode) {
    return {
      ok: false,
      reason: "Sec-Fetch-Site and Sec-Fetch-Mode are missing (browsers always send them on fetch(); raw curl does not)",
      site,
      mode,
    };
  }
  if (mode !== "cors") {
    return { ok: false, reason: `Sec-Fetch-Mode must be "cors" (received "${mode}")`, site, mode };
  }
  if (site === "same-origin") {
    return { ok: true, site, mode };
  }
  if (
    (site === "same-site" || site === "cross-site") &&
    input.requestOrigin !== null &&
    input.requestOrigin !== input.serviceOrigin &&
    isOriginAllowed(input.requestOrigin, input.allowlist ?? DEFAULT_ALLOWED_ORIGINS)
  ) {
    return { ok: true, site, mode };
  }
  return { ok: false, reason: `Sec-Fetch-Site "${site}" is not same-origin or a trusted embedding origin`, site, mode };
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
