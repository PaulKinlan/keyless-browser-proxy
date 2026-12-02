import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { MintRateLimiterStore, QuotaLedgerStore } from "../src/durable-stores.ts";
import { solvePowChallenge } from "../src/token-policy.ts";

function createInMemoryAdapter() {
  let db = new DatabaseSync(":memory:");
  /** @type {number[]} */
  const scheduledAlarms = [];
  let deleteAllCalls = 0;

  return {
    scheduledAlarms,
    get deleteAllCalls() {
      return deleteAllCalls;
    },
    adapter: {
      sqlExec(query, ...bindings) {
        const trimmed = query.trim();
        // Multi-statement DDL uses exec(); parameterized queries use prepare().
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
      async setAlarm(scheduledTimeMs) {
        scheduledAlarms.push(scheduledTimeMs);
      },
      async deleteAll() {
        deleteAllCalls += 1;
        db.close();
        db = new DatabaseSync(":memory:");
      },
    },
  };
}

test("QuotaLedgerStore enforces atomic SQLite quota cap under concurrent bursts and cleans up on alarm()", async () => {
  const mem = createInMemoryAdapter();
  const store = new QuotaLedgerStore(mem.adapter);
  const nowSec = 1_796_000_000;

  const minted = await store.initSession({
    sessionId: "sess_burst_01",
    tokenOrigin: "https://aifoc.us",
    requestOrigin: "https://aifoc.us",
    maxCalls: 3,
    ttlSec: 120,
    nowSec,
  });

  assert.equal(mem.scheduledAlarms.length, 1);
  assert.equal(mem.scheduledAlarms[0], (nowSec + 120 + 60) * 1000);

  // Fire 5 concurrent calls against a 3-call session: exactly 3 succeed and 2 return 429
  const results = await Promise.all(
    Array.from({ length: 5 }, () =>
      store.authorizeAndConsume({
        token: minted.token,
        requestOrigin: "https://aifoc.us",
        mode: "risk-audit",
        nowSec: nowSec + 10,
      }),
    ),
  );

  const okCount = results.filter((r) => r.ok).length;
  const limitedCount = results.filter((r) => !r.ok && r.status === 429 && r.error === "quota_exceeded").length;
  assert.equal(okCount, 3);
  assert.equal(limitedCount, 2);

  // Authorized ledger read requires the session's valid HMAC-signed Bearer token
  const unauthorizedLedger = await store.getAuthorizedLedger({
    token: "forged.token.value",
    nowSec: nowSec + 15,
  });
  assert.equal(unauthorizedLedger.ok, false);
  assert.equal(unauthorizedLedger.status, 401);

  const authorizedLedger = await store.getAuthorizedLedger({
    token: minted.token,
    nowSec: nowSec + 15,
  });
  assert.equal(authorizedLedger.ok, true);
  if (authorizedLedger.ok) {
    assert.equal(authorizedLedger.usedCalls, 3);
    assert.equal(authorizedLedger.remainingCalls, 0);
  }

  // Alarm before expiration should NOT delete state
  const earlyAlarm = await store.handleAlarm(nowSec + 60);
  assert.equal(earlyAlarm.cleanedUp, false);
  assert.equal(mem.deleteAllCalls, 0);
  assert.equal(store.getLedger().found, true);

  // Alarm at/after expiration purges Durable Object storage
  const expiredAlarm = await store.handleAlarm(nowSec + 125);
  assert.equal(expiredAlarm.cleanedUp, true);
  assert.equal(mem.deleteAllCalls, 1);
  assert.equal(store.getLedger().found, false);
});

test("MintRateLimiterStore enforces global mint cap, window reset, single-use PoW, and alarm cleanup", async () => {
  const mem = createInMemoryAdapter();
  const limiter = new MintRateLimiterStore(mem.adapter, { maxMints: 3, windowSec: 60 });
  const nowSec = 1_796_000_000;

  // Consume 3 mint slots -> 4th fails with 429 mint_rate_limited
  for (let i = 0; i < 3; i++) {
    const res = await limiter.consumeMintSlot({ nowSec: nowSec + i });
    assert.equal(res.ok, true);
  }
  const blocked = await limiter.consumeMintSlot({ nowSec: nowSec + 10 });
  assert.equal(blocked.ok, false);
  assert.equal(blocked.status, 429);
  if (!blocked.ok) {
    assert.equal(blocked.error, "mint_rate_limited");
    assert.ok((blocked.retryAfterSec ?? 0) >= 40);
  }

  // After 60s window expires, minting resets cleanly
  const afterWindow = nowSec + 61;
  limiter.setPowRequired(true, afterWindow);

  // Missing PoW fails closed with 403 pow_required
  const noPow = await limiter.consumeMintSlot({ nowSec: afterWindow });
  assert.equal(noPow.ok, false);
  assert.equal(noPow.status, 403);
  if (!noPow.ok) {
    assert.equal(noPow.error, "pow_required");
  }

  // Issue challenge, fail wrong solution, pass valid solved proof, reject replay
  const challenge = await limiter.issueChallenge(10, afterWindow);
  const wrongPow = await limiter.consumeMintSlot({
    nowSec: afterWindow + 1,
    pow: { challengeId: challenge.challengeId, solution: "not-a-valid-solution-xxxx" },
  });
  assert.equal(wrongPow.ok, false);
  assert.equal(wrongPow.status, 403);

  const solved = await solvePowChallenge(challenge.nonce, challenge.difficultyBits);
  const goodPow = await limiter.consumeMintSlot({
    nowSec: afterWindow + 2,
    pow: { challengeId: challenge.challengeId, solution: solved.solution },
  });
  assert.equal(goodPow.ok, true);
  if (goodPow.ok) {
    assert.equal(goodPow.powVerified, true);
    assert.ok((goodPow.powLeadingZeroBits ?? 0) >= 10);
  }

  const replayed = await limiter.consumeMintSlot({
    nowSec: afterWindow + 3,
    pow: { challengeId: challenge.challengeId, solution: solved.solution },
  });
  assert.equal(replayed.ok, false);
  if (!replayed.ok) {
    assert.equal(replayed.error, "pow_replayed");
  }

  // Disable PoW and verify alarm() purges expired window & challenges
  limiter.setPowRequired(false, afterWindow + 4);
  const alarmResult = await limiter.handleAlarm(afterWindow + 200);
  assert.equal(alarmResult.cleanedUpAll, true);
  assert.equal(mem.deleteAllCalls, 1);
});
