import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_ALLOWED_ORIGINS,
  countLeadingZeroBits,
  executeProtectedUpstreamInference,
  generateEphemeralSecret,
  generateSyntheticAnalysis,
  isOriginAllowed,
  isValidSessionId,
  mintSessionToken,
  normalizeCanonicalOrigin,
  parseUnverifiedTokenPayload,
  solvePowChallenge,
  verifyPowSolution,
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

test("verifySessionToken verifies HMAC signature BEFORE parsing payload JSON or claim types", async () => {
  const nowSec = 1_796_000_000;
  const minted = await mintSessionToken({
    sessionId: "sess_sig_first_1",
    origin: "https://aifoc.us",
    maxCalls: 3,
    ttlSec: 120,
    hmacSecret: TEST_SECRET,
    nowSec,
  });
  const [headerB64, , sigB64] = minted.token.split(".");

  // Corrupted non-JSON payload with old signature must return invalid_signature, NOT malformed_token
  const garbagePayload = Buffer.from("{not-valid-json", "utf8").toString("base64url");
  const res1 = await verifySessionToken({
    token: `${headerB64}.${garbagePayload}.${sigB64}`,
    expectedOrigin: "https://aifoc.us",
    hmacSecret: TEST_SECRET,
    nowSec: nowSec + 5,
  });
  assert.equal(res1.ok, false);
  if (!res1.ok) {
    assert.equal(res1.code, "invalid_signature");
  }

  // Invalid claim type (max: 0) with forged signature must return invalid_signature, NOT malformed_token
  const badClaimPayload = Buffer.from(
    JSON.stringify({ ...minted.payload, max: 0 }),
    "utf8",
  ).toString("base64url");
  const res2 = await verifySessionToken({
    token: `${headerB64}.${badClaimPayload}.${sigB64}`,
    expectedOrigin: "https://aifoc.us",
    hmacSecret: TEST_SECRET,
    nowSec: nowSec + 5,
  });
  assert.equal(res2.ok, false);
  if (!res2.ok) {
    assert.equal(res2.code, "invalid_signature");
  }

  // Future iat beyond clock skew returns token_not_yet_valid
  const futureCheck = await verifySessionToken({
    token: minted.token,
    expectedOrigin: "https://aifoc.us",
    hmacSecret: TEST_SECRET,
    nowSec: nowSec - 120,
  });
  assert.equal(futureCheck.ok, false);
  if (!futureCheck.ok) {
    assert.equal(futureCheck.code, "token_not_yet_valid");
  }
});

test("SHA-256 Proof-of-Work solver and verifier enforce leading zero bit difficulty", async () => {
  assert.equal(countLeadingZeroBits(new Uint8Array([0x00, 0x0f])), 12);
  assert.equal(countLeadingZeroBits(new Uint8Array([0x00, 0x03])), 14);

  const nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
  const solved = await solvePowChallenge(nonce, 10);
  assert.ok(solved.leadingZeroBits >= 10);
  assert.ok(solved.attempts >= 1);

  const valid = await verifyPowSolution(nonce, solved.solution, 10);
  assert.equal(valid.ok, true);
  assert.equal(valid.digestHex, solved.digestHex);

  const wrongNonce = await verifyPowSolution("0000000000000000", solved.solution, 16);
  assert.equal(wrongNonce.ok, false);
});

test("executeProtectedUpstreamInference rejects missing/invalid secret and verifies Worker-injected secret", async () => {
  const expectedSecret = "kbp_upstream_test_secret_0123456789abcdef";

  const noSecretReq = new Request("https://upstream.internal/api/_upstream/infer", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ prompt: "check secret", mode: "risk-audit" }),
  });
  const missingRes = await executeProtectedUpstreamInference(noSecretReq, expectedSecret);
  assert.equal(missingRes.ok, false);
  assert.equal(missingRes.status, 403);
  if (!missingRes.ok) {
    assert.equal(missingRes.error, "upstream_secret_required");
  }

  const wrongSecretReq = new Request("https://upstream.internal/api/_upstream/infer", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Upstream-Secret": "wrong-secret",
    },
    body: JSON.stringify({ prompt: "check secret", mode: "risk-audit" }),
  });
  const invalidRes = await executeProtectedUpstreamInference(wrongSecretReq, expectedSecret);
  assert.equal(invalidRes.ok, false);
  assert.equal(invalidRes.status, 403);
  if (!invalidRes.ok) {
    assert.equal(invalidRes.error, "upstream_secret_invalid");
  }

  const validReq = new Request("https://upstream.internal/api/_upstream/infer", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Upstream-Secret": expectedSecret,
    },
    body: JSON.stringify({ prompt: "Evaluate static API key risk.", mode: "risk-audit" }),
  });
  const okRes = await executeProtectedUpstreamInference(validReq, expectedSecret);
  assert.equal(okRes.ok, true);
  if (okRes.ok) {
    assert.equal(okRes.upstreamHop.injectedHeader, "X-Upstream-Secret");
    assert.equal(okRes.upstreamHop.upstreamVerified, true);
    assert.equal(okRes.upstreamHop.exposedToBrowser, false);
    assert.equal(okRes.upstreamHop.secretSha256Prefix.length, 12);
    assert.ok(!JSON.stringify(okRes).includes(expectedSecret));
  }
});
