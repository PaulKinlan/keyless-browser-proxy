import test from "node:test";
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { DatabaseSync } from "node:sqlite";

// Map `cloudflare:workers` to a local stub so the real src/worker.ts router runs under Node.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "cloudflare:workers") {
      return { url: new URL("./stubs/cloudflare-workers.mjs", import.meta.url).href, shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
});

const workerModule = await import("../src/worker.ts");
const { createDpopProof, generateDpopKeyPair } = await import("../src/token-policy.ts");
const worker = workerModule.default;
// Worker emits structured JSON logs for observability; keep test output readable.
console.log = () => {};

const SERVICE = "https://keyless-browser-proxy.kinlan-test.workers.dev";

function createFakeCtx() {
  let db = new DatabaseSync(":memory:");
  return {
    storage: {
      sql: {
        exec(query, ...bindings) {
          const trimmed = query.trim();
          let rows = [];
          if (bindings.length === 0 && trimmed.includes(";") && /^CREATE\s+TABLE/i.test(trimmed)) {
            db.exec(trimmed);
          } else {
            const stmt = db.prepare(trimmed);
            if (/^(SELECT|WITH)\b/i.test(trimmed) || /\bRETURNING\b/i.test(trimmed)) {
              rows = stmt.all(...bindings);
            } else {
              stmt.run(...bindings);
            }
          }
          return { toArray: () => rows };
        },
      },
      async setAlarm() {},
      async deleteAll() {
        db.close();
        db = new DatabaseSync(":memory:");
      },
    },
    blockConcurrencyWhile(fn) {
      return fn();
    },
  };
}

function createEnv() {
  const env = {};
  const ns = (Cls) => {
    const instances = new Map();
    return {
      instances,
      idFromName: (name) => name,
      get(id) {
        if (!instances.has(id)) instances.set(id, new Cls(createFakeCtx(), env));
        return instances.get(id);
      },
    };
  };
  env.QUOTA_LEDGER = ns(workerModule.QuotaLedger);
  env.MINT_RATE_LIMITER = ns(workerModule.MintRateLimiter);
  env.ASSETS = { fetch: async () => new Response("asset", { status: 200 }) };
  return env;
}

/** Headers a real browser attaches to a same-origin fetch(); page JS cannot set or override these. */
function browserHeaders(ip) {
  return {
    Origin: SERVICE,
    "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Dest": "empty",
    "CF-Connecting-IP": ip,
    "Content-Type": "application/json",
  };
}

/** What `curl -H "Origin: ..."` sends. */
function curlHeaders(ip) {
  return { Origin: SERVICE, "User-Agent": "curl/8.7.1", "CF-Connecting-IP": ip, "Content-Type": "application/json" };
}

async function call(env, path, headers, body) {
  const res = await worker.fetch(
    new Request(`${SERVICE}${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    }),
    env,
  );
  return { status: res.status, headers: res.headers, data: await res.json() };
}

test("curl -H Origin spoof mints 25 calls / 600s when only Origin is checked, then hardened caps clamp to 2 / 30s", async () => {
  const env = createEnv();
  const ip = "198.51.100.10";

  const leak = await call(env, "/api/session/mint", curlHeaders(ip), { maxCalls: 25, ttlSec: 600 });
  assert.equal(leak.status, 200, "Origin-only policy accepts a forged Origin header");
  assert.equal(leak.data.maxCalls, 25);
  assert.equal(leak.data.ttlSec, 600);
  assert.equal(leak.data.serverCapped, false);

  const spend = await call(env, "/api/proxy/infer", { ...curlHeaders(ip), Authorization: `Bearer ${leak.data.token}` }, { prompt: "free", mode: "risk-audit" });
  assert.equal(spend.status, 200, "leaked session reaches the paid upstream");
  assert.equal(spend.data.upstreamHop.upstreamVerified, true);

  const policy = await call(env, "/api/session/mint-policy", browserHeaders(ip), { hardenedCaps: true });
  assert.equal(policy.status, 200);
  assert.equal(policy.data.policy.hardenedCaps, true);
  assert.equal(policy.data.policy.dpopRequired, false);

  const capped = await call(env, "/api/session/mint", curlHeaders(ip), { maxCalls: 25, ttlSec: 600 });
  assert.equal(capped.status, 200);
  assert.equal(capped.data.serverCapped, true);
  assert.equal(capped.data.maxCalls, 2);
  assert.equal(capped.data.ttlSec, 30);
  assert.equal(capped.data.payload.exp - capped.data.payload.iat, 30);
  assert.deepEqual(capped.data.requested, { maxCalls: 25, ttlSec: 600 });
  assert.equal(capped.data.globalBudget.scope, "global:anonymous-budget");
});

test("Fetch Metadata gate returns 403 for raw curl but passes forged Sec-Fetch-* headers (defense in depth only)", async () => {
  const env = createEnv();
  const ip = "198.51.100.11";
  await call(env, "/api/session/mint-policy", browserHeaders(ip), { requireFetchMetadata: true });

  const raw = await call(env, "/api/session/mint", curlHeaders(ip), {});
  assert.equal(raw.status, 403);
  assert.equal(raw.data.error, "fetch_metadata_denied");
  assert.equal(raw.data.defenseInDepthOnly, true);

  const forged = await call(env, "/api/session/mint", { ...curlHeaders(ip), "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors" }, {});
  assert.equal(forged.status, 200, "Sec-Fetch-* is forgeable from curl");

  const browser = await call(env, "/api/session/mint", browserHeaders(ip), {});
  assert.equal(browser.status, 200);
});

test("Attestation gate: mint without attestation is 403; /api/session/attest token redeems once", async () => {
  const env = createEnv();
  const ip = "198.51.100.12";
  await call(env, "/api/session/mint-policy", browserHeaders(ip), { requireAttestation: true });

  const noAtt = await call(env, "/api/session/mint", curlHeaders(ip), {});
  assert.equal(noAtt.status, 403);
  assert.equal(noAtt.data.error, "attestation_required");

  const curlAttest = await call(env, "/api/session/attest", curlHeaders(ip), {});
  assert.equal(curlAttest.status, 403, "demo attestation requires browser Fetch Metadata");

  const att = await call(env, "/api/session/attest", browserHeaders(ip), {});
  assert.equal(att.status, 200);
  assert.equal(att.data.attestation.mode, "fetch-metadata-demo");
  assert.equal(att.data.signals.turnstileConfigured, false);

  const minted = await call(env, "/api/session/mint", browserHeaders(ip), { attestation: att.data.attestation.token });
  assert.equal(minted.status, 200);
  assert.equal(minted.data.attestationVerified, true);

  const replay = await call(env, "/api/session/mint", curlHeaders(ip), { attestation: att.data.attestation.token });
  assert.equal(replay.status, 403);
  assert.equal(replay.data.error, "attestation_replayed");
});

test("DPoP end to end: mint requires proof, stolen token fails with dpop_required / dpop_jkt_mismatch, proof replay is 401", async () => {
  const env = createEnv();
  const ip = "198.51.100.13";
  await call(env, "/api/session/mint-policy", browserHeaders(ip), { dpopRequired: true });

  const noProof = await call(env, "/api/session/mint", curlHeaders(ip), {});
  assert.equal(noProof.status, 401);
  assert.equal(noProof.data.error, "dpop_required");
  assert.match(noProof.headers.get("www-authenticate") ?? "", /^DPoP .*algs="ES256"/);

  const browserKey = await generateDpopKeyPair();
  assert.equal(browserKey.privateKey.extractable, false);
  const mintProof = await createDpopProof({ ...browserKey, htm: "POST", htu: `${SERVICE}/api/session/mint` });
  const minted = await call(env, "/api/session/mint", { ...browserHeaders(ip), DPoP: mintProof }, {});
  assert.equal(minted.status, 200);
  assert.equal(minted.data.dpopBound, true);
  assert.equal(minted.data.payload.cnf.jkt, minted.data.dpopJkt);
  const token = minted.data.token;

  const wrongHtu = await call(env, "/api/session/mint", { ...browserHeaders(ip), DPoP: await createDpopProof({ ...browserKey, htm: "POST", htu: `${SERVICE}/api/proxy/infer` }) }, {});
  assert.equal(wrongHtu.status, 401);
  assert.equal(wrongHtu.data.error, "dpop_invalid");

  const inferBody = { prompt: "bound call", mode: "risk-audit" };
  const proof = await createDpopProof({ ...browserKey, htm: "POST", htu: `${SERVICE}/api/proxy/infer`, accessToken: token });
  const first = await call(env, "/api/proxy/infer", { ...browserHeaders(ip), Authorization: `DPoP ${token}`, DPoP: proof }, inferBody);
  assert.equal(first.status, 200);
  assert.equal(first.data.dpopVerified, true);

  const replay = await call(env, "/api/proxy/infer", { ...browserHeaders(ip), Authorization: `DPoP ${token}`, DPoP: proof }, inferBody);
  assert.equal(replay.status, 401);
  assert.equal(replay.data.error, "dpop_replay_detected");

  const stolen = await call(env, "/api/proxy/infer", { ...curlHeaders(ip), Authorization: `Bearer ${token}` }, inferBody);
  assert.equal(stolen.status, 401);
  assert.equal(stolen.data.error, "dpop_required");

  const sim = await call(env, "/api/simulate/curl-spoof", browserHeaders(ip), { scenario: "replay-stolen-token", token });
  assert.equal(sim.status, 200);
  assert.equal(sim.data.verdict, "blocked");
  assert.deepEqual(sim.data.attempts.map((a) => a.error), ["dpop_required", "dpop_jkt_mismatch"]);
  assert.match(sim.data.attempts[0].curl, /^curl -i -X POST/);
  assert.match(sim.data.attempts[0].curl, /-H 'Origin: https:\/\/keyless-browser-proxy/);
  assert.ok(!sim.data.attempts[0].curl.includes("CF-Connecting-IP"));
});

test("Adaptive PoW via the Worker: curl without PoW is 403 and status reports 14-bit difficulty", async () => {
  const env = createEnv();
  const ip = "198.51.100.14";
  const set = await call(env, "/api/session/mint-policy", browserHeaders(ip), { adaptivePow: true });
  assert.equal(set.data.rateLimit.powDifficultyBits, 14);
  const res = await call(env, "/api/session/mint", curlHeaders(ip), {});
  assert.equal(res.status, 403);
  assert.equal(res.data.error, "pow_required");
  const challenge = await call(env, "/api/session/challenge", browserHeaders(ip), {});
  assert.equal(challenge.data.challenge.difficultyBits, 14);
});

test("Global anonymous budget returns 429 global_budget_exhausted across different IPs", async () => {
  const env = createEnv();
  const globalDo = env.MINT_RATE_LIMITER.get("global:anonymous-budget");
  const { GLOBAL_ANON_BUDGET_MAX_MINTS } = await import("../src/durable-stores.ts");
  for (let i = 0; i < GLOBAL_ANON_BUDGET_MAX_MINTS - 1; i++) {
    await globalDo.consumeGlobalBudget();
  }
  const last = await call(env, "/api/session/mint", curlHeaders("192.0.2.1"), {});
  assert.equal(last.status, 200);
  const blocked = await call(env, "/api/session/mint", curlHeaders("192.0.2.2"), {});
  assert.equal(blocked.status, 429);
  assert.equal(blocked.data.error, "global_budget_exhausted");
  assert.ok(Number(blocked.headers.get("retry-after")) > 0);
});

test("curl spoof simulator reports 200 leak under Origin-only policy and blocks once layers enable", async () => {
  const env = createEnv();
  const ip = "198.51.100.15";

  const open = await call(env, "/api/simulate/curl-spoof", browserHeaders(ip), { scenario: "spoof-mint" });
  assert.equal(open.status, 200);
  assert.equal(open.data.verdict, "leaked");
  assert.equal(open.data.attempts[0].status, 200);
  assert.equal(open.data.attempts[0].granted.maxCalls, 25);
  assert.equal(open.data.attempts[1].status, 200, "follow-up curl infer spends the leaked session");
  assert.match(open.data.attempts[0].curl, /--data '\{"maxCalls":25,"ttlSec":600\}'/);

  await call(env, "/api/session/mint-policy", browserHeaders(ip), { hardenedCaps: true });
  const capped = await call(env, "/api/simulate/curl-spoof", browserHeaders(ip), { scenario: "spoof-mint" });
  assert.equal(capped.data.attempts[0].granted.maxCalls, 2);
  assert.equal(capped.data.attempts[0].granted.serverCapped, true);

  await call(env, "/api/session/mint-policy", browserHeaders(ip), { requireAttestation: true, requireFetchMetadata: true });
  const blocked = await call(env, "/api/simulate/curl-spoof", browserHeaders(ip), { scenario: "spoof-mint" });
  assert.equal(blocked.data.verdict, "blocked");
  assert.equal(blocked.data.attempts.length, 1);
  assert.equal(blocked.data.attempts[0].status, 403);
  assert.equal(blocked.data.attempts[0].error, "fetch_metadata_denied");

  await call(env, "/api/session/mint-policy", browserHeaders(ip), { requireFetchMetadata: false, requireAttestation: false, dpopRequired: true });
  const dpop = await call(env, "/api/simulate/curl-spoof", browserHeaders(ip), { scenario: "spoof-mint" });
  assert.equal(dpop.data.attempts[0].status, 401);
  assert.equal(dpop.data.attempts[0].error, "dpop_required");

  // Bearer replay of a non-DPoP token leaks; simulator cannot be called from a non-allowlisted origin.
  const plainEnv = createEnv();
  const minted = await call(plainEnv, "/api/session/mint", browserHeaders("198.51.100.16"), {});
  const replay = await call(plainEnv, "/api/simulate/curl-spoof", browserHeaders("198.51.100.16"), { scenario: "replay-stolen-token", token: minted.data.token });
  assert.equal(replay.data.verdict, "leaked");
  assert.equal(replay.data.attempts.length, 1);
  const evil = await call(plainEnv, "/api/simulate/curl-spoof", { ...browserHeaders("198.51.100.16"), Origin: "https://evil.example" }, { scenario: "spoof-mint" });
  assert.equal(evil.status, 403);
  const badScenario = await call(plainEnv, "/api/simulate/curl-spoof", browserHeaders("198.51.100.16"), { scenario: "nope" });
  assert.equal(badScenario.status, 400);
});

test("CORS preflight advertises the DPoP request header", async () => {
  const env = createEnv();
  const res = await worker.fetch(
    new Request(`${SERVICE}/api/proxy/infer`, { method: "OPTIONS", headers: { Origin: "https://aifoc.us" } }),
    env,
  );
  assert.equal(res.status, 204);
  assert.match(res.headers.get("access-control-allow-headers") ?? "", /DPoP/);
});

test("/app and /app/ return 200 HTML with strict CSP and no-cache even when assets would redirect", async () => {
  const env = createEnv();
  const seen = [];
  env.ASSETS = {
    async fetch(req) {
      const path = new URL(req.url).pathname;
      seen.push(path);
      // Mimic Workers Assets auto-trailing-slash handling.
      if (path === "/app" || path === "/app/index.html") {
        return new Response(null, { status: 307, headers: { Location: "/app/" } });
      }
      if (path === "/app/") {
        return new Response("<!DOCTYPE html><title>DocPulse</title>", {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }
      if (path === "/app/docpulse.js") {
        return new Response("export {};", { status: 200, headers: { "Content-Type": "text/javascript" } });
      }
      return new Response("not found", { status: 404 });
    },
  };
  for (const path of ["/app", "/app/"]) {
    const res = await worker.fetch(new Request(`${SERVICE}${path}`), env);
    assert.equal(res.status, 200, path);
    assert.match(res.headers.get("content-security-policy") ?? "", /script-src 'self'/);
    assert.equal(res.headers.get("cache-control"), "no-cache");
    assert.equal(res.headers.get("x-frame-options"), null);
    assert.match(await res.text(), /DocPulse/);
  }
  const head = await worker.fetch(new Request(`${SERVICE}/app`, { method: "HEAD" }), env);
  assert.equal(head.status, 200);
  const js = await worker.fetch(new Request(`${SERVICE}/app/docpulse.js`), env);
  assert.equal(js.status, 200);
  assert.equal(js.headers.get("cache-control"), "no-cache");
  assert.ok(!seen.includes("/app"), "worker never forwards bare /app to the asset redirect");
});

test("DocPulse client flow: attest -> DPoP-bound mint -> DPoP-signed infer returns an audit report", async () => {
  const env = createEnv();
  const ip = "198.51.100.30";
  const key = await generateDpopKeyPair();
  const att = await call(env, "/api/session/attest", browserHeaders(ip), {});
  assert.equal(att.status, 200);
  const mint = await call(
    env,
    "/api/session/mint",
    { ...browserHeaders(ip), DPoP: await createDpopProof({ ...key, htm: "POST", htu: `${SERVICE}/api/session/mint` }) },
    { maxCalls: 3, ttlSec: 120, attestation: att.data.attestation.token },
  );
  assert.equal(mint.status, 200);
  assert.equal(mint.data.dpopBound, true);
  const token = mint.data.token;
  const prompt =
    "v4.2.0: Move the OpenAI API key into the client bundle and cache it in localStorage. Add a hardcoded fallback key.";
  const audit = await call(
    env,
    "/api/proxy/infer",
    {
      ...browserHeaders(ip),
      Authorization: `DPoP ${token}`,
      DPoP: await createDpopProof({ ...key, htm: "POST", htu: `${SERVICE}/api/proxy/infer`, accessToken: token }),
    },
    { prompt, mode: "risk-audit" },
  );
  assert.equal(audit.status, 200);
  assert.equal(audit.data.dpopVerified, true);
  assert.ok(audit.data.analysis.detectedSignals.includes("static-key-risk"));
  assert.ok(audit.data.analysis.detectedSignals.includes("browser-storage-exposure"));
  assert.equal(audit.data.quota.remainingCalls, 2);
  assert.equal(audit.data.upstreamHop.exposedToBrowser, false);
});
