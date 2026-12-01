import test from "node:test";
import assert from "node:assert/strict";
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
} from "../src/token-policy.ts";

const TEST_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function flipOneBase64UrlChar(segment, index = 0) {
  const ch = segment[index];
  const replacement = ch === "A" ? "B" : "A";
  return segment.slice(0, index) + replacement + segment.slice(index + 1);
}

test("isOriginAllowed accepts allowlisted production, aifoc.us, and localhost origins", () => {
  assert.equal(
    isOriginAllowed("https://keyless-browser-proxy.kinlan-test.workers.dev"),
    true,
  );
  assert.equal(isOriginAllowed("https://aifoc.us"), true);
  assert.equal(isOriginAllowed("https://tools.aifoc.us"), true);
  assert.equal(isOriginAllowed("http://localhost"), true);
  assert.equal(isOriginAllowed("http://localhost:8787"), true);
  assert.equal(isOriginAllowed("http://127.0.0.1:3000"), true);
});

test("isOriginAllowed rejects untrusted, non-canonical, and spoofed origins", () => {
  const rejected = [
    "https://evil.example",
    "https://aifoc.us.evil.example",
    "https://evil-aifoc.us",
    "http://localhost.evil.example:8787",
    "https://aifoc.us/dangerous/",
    "https://user:pass@aifoc.us",
    "ftp://localhost:21",
    "javascript:alert(1)",
    "null",
    "",
    null,
    undefined,
  ];
  for (const candidate of rejected) {
    assert.equal(
      isOriginAllowed(candidate, DEFAULT_ALLOWED_ORIGINS),
      false,
      `Expected origin ${String(candidate)} to be rejected`,
    );
  }
});

test("normalizeCanonicalOrigin and isValidSessionId validate inputs strictly", () => {
  assert.equal(normalizeCanonicalOrigin("https://evil.example"), "https://evil.example");
  assert.equal(normalizeCanonicalOrigin("https://evil.example/path"), null);
  assert.equal(normalizeCanonicalOrigin("null"), null);
  assert.equal(isValidSessionId("session-12345678"), true);
  assert.equal(isValidSessionId("short"), false);
  assert.equal(isValidSessionId("bad/session/id"), false);
});

test("mintSessionToken and verifySessionToken round-trip valid HMAC-SHA256 tokens", async () => {
  const nowSec = 1_796_000_000;
  const minted = await mintSessionToken({
    sessionId: "sess_abc12345",
    origin: "https://aifoc.us",
    maxCalls: 3,
    ttlSec: 120,
    hmacSecret: TEST_SECRET,
    nowSec,
  });

  assert.equal(minted.token.split(".").length, 3);
  assert.equal(minted.header.alg, "HS256");
  assert.equal(minted.header.typ, "KBP+JWT");
  assert.equal(minted.payload.sid, "sess_abc12345");
  assert.equal(minted.payload.org, "https://aifoc.us");
  assert.equal(minted.payload.max, 3);
  assert.equal(minted.payload.iat, nowSec);
  assert.equal(minted.payload.exp, nowSec + 120);

  const verified = await verifySessionToken({
    token: minted.token,
    expectedOrigin: "https://aifoc.us",
    hmacSecret: TEST_SECRET,
    nowSec: nowSec + 119,
  });
  assert.equal(verified.ok, true);
  if (verified.ok) {
    assert.equal(verified.payload.jti, minted.payload.jti);
    assert.equal(verified.payload.sid, "sess_abc12345");
  }
});

test("verifySessionToken rejects expired tokens at and after exp", async () => {
  const nowSec = 1_796_000_000;
  const minted = await mintSessionToken({
    sessionId: "sess_expiry_test",
    origin: "http://localhost:8787",
    maxCalls: 5,
    ttlSec: 60,
    hmacSecret: TEST_SECRET,
    nowSec,
  });

  const atExp = await verifySessionToken({
    token: minted.token,
    expectedOrigin: "http://localhost:8787",
    hmacSecret: TEST_SECRET,
    nowSec: nowSec + 60,
  });
  assert.equal(atExp.ok, false);
  if (!atExp.ok) {
    assert.equal(atExp.code, "token_expired");
  }
});

test("verifySessionToken detects 1-byte tampering in signature and payload", async () => {
  const nowSec = 1_796_000_000;
  const minted = await mintSessionToken({
    sessionId: "sess_tamper_test",
    origin: "https://keyless-browser-proxy.kinlan-test.workers.dev",
    maxCalls: 3,
    ttlSec: 120,
    hmacSecret: TEST_SECRET,
    nowSec,
  });

  const [headerB64, payloadB64, sigB64] = minted.token.split(".");

  // 1-byte tamper on signature
  const tamperedSigToken = `${headerB64}.${payloadB64}.${flipOneBase64UrlChar(sigB64, 5)}`;
  const sigResult = await verifySessionToken({
    token: tamperedSigToken,
    expectedOrigin: "https://keyless-browser-proxy.kinlan-test.workers.dev",
    hmacSecret: TEST_SECRET,
    nowSec: nowSec + 10,
  });
  assert.equal(sigResult.ok, false);
  if (!sigResult.ok) {
    assert.equal(sigResult.code, "invalid_signature");
  }

  // Forge payload claim (e.g. changing max calls from 3 to 99) keeping old signature
  const forgedPayloadObj = { ...minted.payload, max: 99, org: "https://evil.example" };
  const forgedPayloadB64 = Buffer.from(JSON.stringify(forgedPayloadObj), "utf8").toString("base64url");
  const forgedToken = `${headerB64}.${forgedPayloadB64}.${sigB64}`;
  const forgedResult = await verifySessionToken({
    token: forgedToken,
    expectedOrigin: "https://keyless-browser-proxy.kinlan-test.workers.dev",
    hmacSecret: TEST_SECRET,
    nowSec: nowSec + 10,
  });
  assert.equal(forgedResult.ok, false);
  if (!forgedResult.ok) {
    assert.equal(forgedResult.code, "invalid_signature");
  }
});

test("verifySessionToken rejects origin mismatch and wrong HMAC secret", async () => {
  const nowSec = 1_796_000_000;
  const minted = await mintSessionToken({
    sessionId: "sess_origin_test",
    origin: "https://aifoc.us",
    maxCalls: 3,
    ttlSec: 120,
    hmacSecret: TEST_SECRET,
    nowSec,
  });

  const mismatch = await verifySessionToken({
    token: minted.token,
    expectedOrigin: "https://evil.example",
    hmacSecret: TEST_SECRET,
    nowSec: nowSec + 5,
  });
  assert.equal(mismatch.ok, false);
  if (!mismatch.ok) {
    assert.equal(mismatch.code, "origin_denied");
  }

  const wrongSecret = await verifySessionToken({
    token: minted.token,
    expectedOrigin: "https://aifoc.us",
    hmacSecret: generateEphemeralSecret(),
    nowSec: nowSec + 5,
  });
  assert.equal(wrongSecret.ok, false);
  if (!wrongSecret.ok) {
    assert.equal(wrongSecret.code, "invalid_signature");
  }
});

test("verifySessionToken and parseUnverifiedTokenPayload reject malformed inputs", async () => {
  assert.equal(parseUnverifiedTokenPayload("not-a-jwt"), null);
  assert.equal(parseUnverifiedTokenPayload("a.b"), null);

  const malformed = await verifySessionToken({
    token: "abc.def",
    expectedOrigin: "https://aifoc.us",
    hmacSecret: TEST_SECRET,
  });
  assert.equal(malformed.ok, false);
  if (!malformed.ok) {
    assert.equal(malformed.code, "malformed_token");
  }
});

test("generateSyntheticAnalysis produces deterministic structured output across modes", () => {
  const prompt =
    "Our SPA stores an OpenAI API key in localStorage and sends Bearer tokens without Origin checks or quota limits.";

  const a1 = generateSyntheticAnalysis(prompt, "risk-audit");
  const a2 = generateSyntheticAnalysis(prompt, "risk-audit");
  assert.deepEqual(a1, a2);
  assert.equal(a1.mode, "risk-audit");
  assert.equal(a1.executionBoundary, "edge-proxy-synthetic-backend");
  assert.equal(a1.metrics.wordCount, 19);
  assert.ok(a1.detectedSignals.includes("static-key-risk"));
  assert.ok(a1.detectedSignals.includes("browser-storage-exposure"));
  assert.ok(a1.detectedSignals.includes("origin-binding"));
  assert.ok(a1.detectedSignals.includes("quota-rate-limit"));

  const edge = generateSyntheticAnalysis("Offload prompts to WebGPU on-device or cap ephemeral TTL.", "edge-architecture");
  assert.equal(edge.mode, "edge-architecture");
  assert.ok(edge.detectedSignals.includes("on-device-offload"));
  assert.ok(edge.detectedSignals.includes("ephemeral-token"));
  assert.notEqual(edge.inputDigest, a1.inputDigest);

  const summary = generateSyntheticAnalysis(prompt, "token-summary");
  assert.equal(summary.mode, "token-summary");
  assert.ok(summary.recommendations.length >= 3);
});
