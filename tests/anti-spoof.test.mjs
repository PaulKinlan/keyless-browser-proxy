import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import {
  GLOBAL_ANON_BUDGET_MAX_MINTS,
  MintRateLimiterStore,
  QuotaLedgerStore,
} from "../src/durable-stores.ts";
import {
  adaptivePowDifficulty,
  computeAccessTokenHash,
  computeEcJwkThumbprint,
  createDpopProof,
  evaluateFetchMetadata,
  generateDpopKeyPair,
  normalizeHtu,
  parseUnverifiedTokenPayload,
  signAttestationToken,
  solvePowChallenge,
  verifyAttestationToken,
  verifyDpopProof,
} from "../src/token-policy.ts";

const INFER_URL = "https://keyless-browser-proxy.kinlan-test.workers.dev/api/proxy/infer";
const MINT_URL = "https://keyless-browser-proxy.kinlan-test.workers.dev/api/session/mint";
const NOW = 1_796_000_000;

function createInMemoryAdapter() {
  let db = new DatabaseSync(":memory:");
  let deleteAllCalls = 0;
  return {
    get deleteAllCalls() {
      return deleteAllCalls;
    },
    adapter: {
      sqlExec(query, ...bindings) {
        const trimmed = query.trim();
        if (bindings.length === 0 && trimmed.includes(";") && /^CREATE\s+TABLE/i.test(trimmed)) {
          db.exec(trimmed);
          return [];
        }
        const stmt = db.prepare(trimmed);
        if (/^(SELECT|WITH)\b/i.test(trimmed) || /\bRETURNING\b/i.test(trimmed)) {
          return stmt.all(...bindings);
        }
        stmt.run(...bindings);
        return [];
      },
      async setAlarm() {},
      async deleteAll() {
        deleteAllCalls += 1;
        db.close();
        db = new DatabaseSync(":memory:");
      },
    },
  };
}

function b64urlToBuf(s) {
  return Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

function rewriteSegment(jwt, index, mutate) {
  const parts = jwt.split(".");
  const obj = JSON.parse(b64urlToBuf(parts[index]).toString("utf8"));
  mutate(obj);
  parts[index] = Buffer.from(JSON.stringify(obj)).toString("base64url");
  return parts.join(".");
}

test("computeEcJwkThumbprint implements RFC 7638 canonical JSON + SHA-256 + base64url", async () => {
  const { publicJwk } = await generateDpopKeyPair();
  const expected = createHash("sha256")
    .update(`{"crv":"P-256","kty":"EC","x":"${publicJwk.x}","y":"${publicJwk.y}"}`)
    .digest("base64url");
  const jkt = await computeEcJwkThumbprint(publicJwk);
  assert.equal(jkt, expected);
  assert.match(jkt, /^[A-Za-z0-9_-]{43}$/);
  // Member order / extra members in the input object do not change the thumbprint.
  const reordered = { y: publicJwk.y, x: publicJwk.x, kty: "EC", crv: "P-256" };
  assert.equal(await computeEcJwkThumbprint(reordered), jkt);
  const other = await generateDpopKeyPair();
  assert.notEqual(await computeEcJwkThumbprint(other.publicJwk), jkt);
  await assert.rejects(() => computeEcJwkThumbprint({ kty: "RSA", n: "x", e: "AQAB" }));
});

test("generateDpopKeyPair produces a non-extractable P-256 private CryptoKey", async () => {
  const { privateKey, publicJwk } = await generateDpopKeyPair();
  assert.equal(privateKey.extractable, false);
  assert.equal(privateKey.algorithm.name, "ECDSA");
  assert.equal(privateKey.algorithm.namedCurve, "P-256");
  await assert.rejects(() => crypto.subtle.exportKey("jwk", privateKey));
  assert.equal("d" in publicJwk, false);
});

test("verifyDpopProof accepts a valid ES256 proof and returns its jkt", async () => {
  const key = await generateDpopKeyPair();
  const token = "header.payload.signature";
  const proof = await createDpopProof({ ...key, htm: "POST", htu: INFER_URL, accessToken: token, nowSec: NOW });
  const res = await verifyDpopProof({
    proofJwt: proof,
    expectedMethod: "post",
    expectedUrl: `${INFER_URL}?ignored=1#frag`,
    expectedAccessToken: token,
    nowSec: NOW + 5,
  });
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.equal(res.jkt, await computeEcJwkThumbprint(key.publicJwk));
    assert.equal(res.payload.ath, await computeAccessTokenHash(token));
    assert.equal(res.header.typ, "dpop+jwt");
  }
  assert.equal(normalizeHtu("https://a.example/p?q=1#f"), "https://a.example/p");
});

test("verifyDpopProof rejects typ, alg, jwk, signature, htm, htu, iat and ath violations", async () => {
  const key = await generateDpopKeyPair();
  const token = "tok.en.value";
  const proof = await createDpopProof({ ...key, htm: "POST", htu: INFER_URL, accessToken: token, nowSec: NOW });
  const base = { expectedMethod: "POST", expectedUrl: INFER_URL, expectedAccessToken: token, nowSec: NOW };

  const cases = [
    ["missing", "", "dpop_invalid"],
    ["typ", rewriteSegment(proof, 0, (h) => (h.typ = "JWT")), "dpop_invalid"],
    ["alg none", rewriteSegment(proof, 0, (h) => (h.alg = "none")), "dpop_invalid"],
    ["private d", rewriteSegment(proof, 0, (h) => (h.jwk.d = "AAAA")), "dpop_invalid"],
    ["payload tamper", rewriteSegment(proof, 1, (p) => (p.htm = "GET")), "dpop_invalid"],
    ["sig tamper", `${proof.slice(0, -4)}AAAA`, "dpop_invalid"],
  ];
  for (const [label, jwt, code] of cases) {
    const res = await verifyDpopProof({ ...base, proofJwt: jwt });
    assert.equal(res.ok, false, label);
    if (!res.ok) assert.equal(res.code, code, label);
  }

  const wrongMethod = await verifyDpopProof({ ...base, proofJwt: proof, expectedMethod: "GET" });
  assert.equal(wrongMethod.ok, false);
  const wrongUrl = await verifyDpopProof({ ...base, proofJwt: proof, expectedUrl: MINT_URL });
  assert.equal(wrongUrl.ok, false);
  const stale = await verifyDpopProof({ ...base, proofJwt: proof, nowSec: NOW + 61 });
  assert.equal(stale.ok, false);
  if (!stale.ok) assert.match(stale.reason, /stale/);
  const future = await verifyDpopProof({ ...base, proofJwt: proof, nowSec: NOW - 11 });
  assert.equal(future.ok, false);

  const athMismatch = await verifyDpopProof({ ...base, proofJwt: proof, expectedAccessToken: "other.token.value" });
  assert.equal(athMismatch.ok, false);
  if (!athMismatch.ok) assert.equal(athMismatch.code, "dpop_ath_mismatch");

  const noAth = await createDpopProof({ ...key, htm: "POST", htu: INFER_URL, nowSec: NOW });
  const noAthRes = await verifyDpopProof({ ...base, proofJwt: noAth });
  assert.equal(noAthRes.ok, false);
  if (!noAthRes.ok) assert.equal(noAthRes.code, "dpop_ath_mismatch");
});

test("QuotaLedgerStore enforces DPoP binding: required, jkt mismatch, ath mismatch, single-use jti", async () => {
  const mem = createInMemoryAdapter();
  const store = new QuotaLedgerStore(mem.adapter);
  const victim = await generateDpopKeyPair();
  const attacker = await generateDpopKeyPair();
  const victimJkt = await computeEcJwkThumbprint(victim.publicJwk);

  const minted = await store.initSession({
    sessionId: "sess_dpop_001",
    tokenOrigin: "https://aifoc.us",
    requestOrigin: "https://aifoc.us",
    maxCalls: 3,
    ttlSec: 120,
    nowSec: NOW,
    dpopJkt: victimJkt,
    dpopMintJti: "mint-jti-0001",
  });
  assert.equal(minted.dpopBound, true);
  assert.equal(minted.payload.cnf?.jkt, victimJkt);
  assert.equal(parseUnverifiedTokenPayload(minted.token)?.cnf?.jkt, victimJkt);

  const call = (dpopProof) =>
    store.authorizeAndConsume({
      token: minted.token,
      requestOrigin: "https://aifoc.us",
      mode: "risk-audit",
      nowSec: NOW + 2,
      dpopProof,
      requestMethod: "POST",
      requestUrl: INFER_URL,
    });

  const noProof = await call(null);
  assert.equal(noProof.ok, false);
  if (!noProof.ok) {
    assert.equal(noProof.status, 401);
    assert.equal(noProof.error, "dpop_required");
  }

  const attackerProof = await createDpopProof({ ...attacker, htm: "POST", htu: INFER_URL, accessToken: minted.token, nowSec: NOW + 1 });
  const mismatch = await call(attackerProof);
  assert.equal(mismatch.ok, false);
  if (!mismatch.ok) assert.equal(mismatch.error, "dpop_jkt_mismatch");

  const wrongTokenProof = await createDpopProof({ ...victim, htm: "POST", htu: INFER_URL, accessToken: "some.other.token", nowSec: NOW + 1 });
  const athRes = await call(wrongTokenProof);
  assert.equal(athRes.ok, false);
  if (!athRes.ok) assert.equal(athRes.error, "dpop_ath_mismatch");

  const goodProof = await createDpopProof({ ...victim, htm: "POST", htu: INFER_URL, accessToken: minted.token, nowSec: NOW + 1 });
  const ok = await call(goodProof);
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.dpopVerified, true);
    assert.equal(ok.quota.usedCalls, 1);
  }

  const replay = await call(goodProof);
  assert.equal(replay.ok, false);
  if (!replay.ok) {
    assert.equal(replay.error, "dpop_replay_detected");
    assert.equal(replay.quota?.usedCalls, 1, "rejected proofs never debit quota");
  }

  // Concurrent burst of the same proof: exactly one may win the jti INSERT.
  const burstProof = await createDpopProof({ ...victim, htm: "POST", htu: INFER_URL, accessToken: minted.token, nowSec: NOW + 2 });
  const burst = await Promise.all([call(burstProof), call(burstProof), call(burstProof)]);
  assert.equal(burst.filter((r) => r.ok).length, 1);
  assert.equal(burst.filter((r) => !r.ok && r.error === "dpop_replay_detected").length, 2);
  assert.equal(store.getLedger().found && store.getLedger().dpopJkt, victimJkt);
});

test("QuotaLedgerStore keeps plain bearer behaviour for sessions minted without DPoP", async () => {
  const store = new QuotaLedgerStore(createInMemoryAdapter().adapter);
  const minted = await store.initSession({
    sessionId: "sess_bearer_01",
    tokenOrigin: "https://aifoc.us",
    requestOrigin: "https://aifoc.us",
    maxCalls: 2,
    ttlSec: 60,
    nowSec: NOW,
  });
  assert.equal(minted.dpopBound, false);
  assert.equal(minted.payload.cnf, undefined);
  const res = await store.authorizeAndConsume({ token: minted.token, requestOrigin: "https://aifoc.us", mode: "risk-audit", nowSec: NOW + 1 });
  assert.equal(res.ok, true);
  if (res.ok) assert.equal(res.dpopVerified, false);
});

test("adaptivePowDifficulty and MintRateLimiterStore escalate 14 -> 16 -> 18 bits with recent mints", async () => {
  assert.equal(adaptivePowDifficulty(0), 14);
  assert.equal(adaptivePowDifficulty(1), 14);
  assert.equal(adaptivePowDifficulty(2), 16);
  assert.equal(adaptivePowDifficulty(3), 16);
  assert.equal(adaptivePowDifficulty(4), 18);
  assert.equal(adaptivePowDifficulty(50), 18);

  const limiter = new MintRateLimiterStore(createInMemoryAdapter().adapter, { maxMints: 10, windowSec: 60 });
  const { policy, rateLimit } = limiter.setPolicy({ adaptivePow: true }, NOW);
  assert.equal(policy.adaptivePow, true);
  assert.equal(policy.powRequired, false, "raw powRequired flag untouched by partial update");
  assert.equal(rateLimit.powRequired, true, "adaptive mode makes PoW effective");
  assert.equal(rateLimit.powDifficultyBits, 14);

  const noPow = await limiter.consumeMintSlot({ nowSec: NOW });
  assert.equal(noPow.ok, false);
  if (!noPow.ok) assert.equal(noPow.error, "pow_required");

  // Pre-fetch a 14-bit challenge while volume is low (attempted hoarding).
  const hoarded = await limiter.issueChallenge(8, NOW);
  assert.equal(hoarded.difficultyBits, 14, "adaptive mode ignores caller-requested difficulty");

  const seen = [];
  for (let i = 0; i < 4; i++) {
    const ch = await limiter.issueChallenge(14, NOW + i);
    seen.push(ch.difficultyBits);
    const solved = await solvePowChallenge(ch.nonce, ch.difficultyBits, 4_000_000);
    const res = await limiter.consumeMintSlot({ nowSec: NOW + i, pow: { challengeId: ch.challengeId, solution: solved.solution } });
    assert.equal(res.ok, true, `mint ${i + 1}`);
  }
  assert.deepEqual(seen, [14, 14, 16, 16]);
  assert.equal(limiter.getStatus(NOW + 5).powDifficultyBits, 18);
  assert.equal((await limiter.issueChallenge(14, NOW + 5)).difficultyBits, 18);

  const solvedHoard = await solvePowChallenge(hoarded.nonce, hoarded.difficultyBits);
  const stale = await limiter.consumeMintSlot({ nowSec: NOW + 6, pow: { challengeId: hoarded.challengeId, solution: solvedHoard.solution } });
  assert.equal(stale.ok, false);
  if (!stale.ok) assert.equal(stale.error, "pow_insufficient_difficulty");
});

test("MintRateLimiterStore global budget opens the circuit breaker with 429 global_budget_exhausted", async () => {
  assert.ok(GLOBAL_ANON_BUDGET_MAX_MINTS >= 50);
  const global = new MintRateLimiterStore(createInMemoryAdapter().adapter, { globalMaxMints: 3, globalWindowSec: 600 });
  for (let i = 0; i < 3; i++) {
    const ok = await global.consumeGlobalBudget(NOW + i);
    assert.equal(ok.ok, true);
    if (ok.ok) assert.equal(ok.globalBudget.scope, "global:anonymous-budget");
  }
  const blocked = await global.consumeGlobalBudget(NOW + 10);
  assert.equal(blocked.ok, false);
  if (!blocked.ok) {
    assert.equal(blocked.status, 429);
    assert.equal(blocked.error, "global_budget_exhausted");
    assert.equal(blocked.retryAfterSec, 590);
  }
  const reset = await global.consumeGlobalBudget(NOW + 600);
  assert.equal(reset.ok, true);
});

test("MintRateLimiterStore attestation gate: required, single-use redemption, origin binding, expiry", async () => {
  const mem = createInMemoryAdapter();
  const limiter = new MintRateLimiterStore(mem.adapter);
  limiter.setPolicy({ requireAttestation: true }, NOW);

  const missing = await limiter.consumeMintSlot({ nowSec: NOW, requestOrigin: "https://aifoc.us" });
  assert.equal(missing.ok, false);
  if (!missing.ok) {
    assert.equal(missing.status, 403);
    assert.equal(missing.error, "attestation_required");
  }

  const att = await limiter.issueAttestation({ origin: "https://aifoc.us", mode: "fetch-metadata-demo", nowSec: NOW });
  const wrongOrigin = await limiter.consumeMintSlot({ nowSec: NOW + 1, attestationToken: att.token, requestOrigin: "https://tools.aifoc.us" });
  assert.equal(wrongOrigin.ok, false);
  if (!wrongOrigin.ok) assert.equal(wrongOrigin.error, "attestation_invalid");

  const forged = await signAttestationToken(
    { v: 1, aid: att.aid, org: "https://aifoc.us", iat: NOW, exp: NOW + 60, mode: "turnstile-siteverify" },
    "attacker-chosen-secret-0123456789",
  );
  const forgedRes = await limiter.consumeMintSlot({ nowSec: NOW + 1, attestationToken: forged, requestOrigin: "https://aifoc.us" });
  assert.equal(forgedRes.ok, false);
  if (!forgedRes.ok) assert.equal(forgedRes.error, "attestation_invalid");

  const redeemed = await limiter.consumeMintSlot({ nowSec: NOW + 2, attestationToken: att.token, requestOrigin: "https://aifoc.us" });
  assert.equal(redeemed.ok, true);
  if (redeemed.ok) {
    assert.equal(redeemed.attestationVerified, true);
    assert.equal(redeemed.attestationMode, "fetch-metadata-demo");
  }

  const replayed = await limiter.consumeMintSlot({ nowSec: NOW + 3, attestationToken: att.token, requestOrigin: "https://aifoc.us" });
  assert.equal(replayed.ok, false);
  if (!replayed.ok) assert.equal(replayed.error, "attestation_replayed");

  const late = await limiter.issueAttestation({ origin: "https://aifoc.us", mode: "fetch-metadata-demo", nowSec: NOW + 10 });
  const expired = await limiter.consumeMintSlot({ nowSec: NOW + 71, attestationToken: late.token, requestOrigin: "https://aifoc.us" });
  assert.equal(expired.ok, false);
  if (!expired.ok) assert.equal(expired.error, "attestation_expired");

  const verifyBad = await verifyAttestationToken({ token: "x.y", hmacSecret: "0123456789abcdef0123", expectedOrigin: "https://aifoc.us" });
  assert.equal(verifyBad.ok, false);

  // Policy flags keep the limiter alive through alarm cleanup until switched off.
  const alarm = await limiter.handleAlarm(NOW + 1000);
  assert.equal(alarm.cleanedUpAll, false);
  limiter.setPolicy({ requireAttestation: false }, NOW + 1001);
  const alarm2 = await limiter.handleAlarm(NOW + 2000);
  assert.equal(alarm2.cleanedUpAll, true);
});

test("evaluateFetchMetadata accepts browser same-origin/trusted-embed CORS and rejects curl-shaped requests", () => {
  const service = "https://keyless-browser-proxy.kinlan-test.workers.dev";
  const ok = evaluateFetchMetadata({ secFetchSite: "same-origin", secFetchMode: "cors", requestOrigin: service, serviceOrigin: service });
  assert.equal(ok.ok, true);
  const embed = evaluateFetchMetadata({ secFetchSite: "cross-site", secFetchMode: "cors", requestOrigin: "https://aifoc.us", serviceOrigin: service });
  assert.equal(embed.ok, true);
  const curl = evaluateFetchMetadata({ secFetchSite: null, secFetchMode: null, requestOrigin: service, serviceOrigin: service });
  assert.equal(curl.ok, false);
  const evil = evaluateFetchMetadata({ secFetchSite: "cross-site", secFetchMode: "cors", requestOrigin: "https://evil.example", serviceOrigin: service });
  assert.equal(evil.ok, false);
  const nav = evaluateFetchMetadata({ secFetchSite: "same-origin", secFetchMode: "navigate", requestOrigin: service, serviceOrigin: service });
  assert.equal(nav.ok, false);
  const none = evaluateFetchMetadata({ secFetchSite: "none", secFetchMode: "cors", requestOrigin: service, serviceOrigin: service });
  assert.equal(none.ok, false);
});
