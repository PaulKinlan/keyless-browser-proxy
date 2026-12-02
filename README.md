# keyless-browser-proxy

Standalone Web + Edge security prototype demonstrating how browser clients invoke downstream inference proxies without holding static API keys in client JavaScript or browser storage.

- **Motivating essays:**
  - [aifoc.us/dangerous/](https://aifoc.us/dangerous/)
  - [aifoc.us/on-device/](https://aifoc.us/on-device/)
- **Primary specifications:**
  - [MDN `SubtleCrypto.sign()`](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/sign)
  - [Cloudflare Durable Objects](https://developers.cloudflare.com/durable-objects/)
- **Live deployment:** `https://keyless-browser-proxy.kinlan-test.workers.dev`

## Architecture

1. **Zero static secrets in client or Worker bundles:** No external LLM API keys exist in `public/` or `src/`. Downstream computation runs through deterministic synthetic inference (`generateSyntheticAnalysis`) behind the cryptographic proxy gate.
2. **Pure WebCrypto token policy (`src/token-policy.ts`):** Implements canonical origin allowlist verification (`isOriginAllowed`), ephemeral compact `HS256` token minting (`mintSessionToken`), and constant-time signature + expiry + origin verification (`verifySessionToken`) with zero Cloudflare-specific imports so Node 25 executes tests directly.
3. **Per-session SQLite `QuotaLedger` Durable Object (`src/worker.ts`):**
   - `POST /api/session/mint` validates the request `Origin` against the allowlist, generates a fresh 256-bit `hmac_secret` stored exclusively inside the session's Durable Object SQLite `session_state` table, and returns a short-TTL signed capability token.
   - `POST /api/proxy/infer` routes `sid` to the session's `QuotaLedger` instance, verifies the HMAC-SHA256 signature, `exp` timestamp, and `Origin` binding, and performs a single-statement atomic SQLite conditional increment (`UPDATE session_state SET used_calls = used_calls + 1 WHERE id = 1 AND used_calls < max_calls RETURNING used_calls, max_calls`).
   - `GET /api/session/:sessionId/ledger` returns quota usage and the SQLite `audit_log` without exposing `hmac_secret`.

## Anti-`curl` spoofing layers

`Origin` is a forbidden header only inside browsers; `curl -H "Origin: ..."` forges it. With every switch off, a forged-Origin mint returns `200` with up to 25 calls / 600 s. The lab adds composable layers (switches are scoped to the caller's Origin+IP bucket via `POST /api/session/mint-policy`; in production they would be fixed server config):

- **Server caps (`hardenedCaps`)**: mint ignores client `maxCalls`/`ttlSec` and clamps to 2 calls / 30 s (`serverCapped: true`).
- **Global spend breaker**: one `MintRateLimiter` instance named `global:anonymous-budget` caps mints across all IPs (240 / 10 min, `429 global_budget_exhausted`). Always on.
- **Adaptive PoW (`adaptivePow`)**: difficulty rises 14 → 16 → 18 bits with recent mints; stale low-difficulty challenges fail with `pow_insufficient_difficulty`.
- **Fetch Metadata (`requireFetchMetadata`)**: `Sec-Fetch-Site` same-origin (or trusted cross-site embed) + `Sec-Fetch-Mode: cors`. Defense in depth only; forgeable from curl.
- **Attestation (`requireAttestation`)**: `POST /api/session/attest` issues a single-use, origin-bound, HMAC-signed token redeemed once at mint. With `TURNSTILE_SECRET_KEY` set it requires a Turnstile Siteverify success; otherwise it runs a labelled Fetch Metadata demo mode. Bot Management zones also reject low `request.cf.botManagement.score`.
- **DPoP (`dpopRequired`, RFC 9449)**: the page generates a non-extractable P-256 key; mint binds the session to its RFC 7638 thumbprint (`cnf.jkt`); `/api/proxy/infer` requires `Authorization: DPoP <token>` + a fresh ES256 proof (`htm`, `htu`, `iat`, `ath`) and records each `jti` in the `dpop_jtis` SQLite table. Errors: `401 dpop_required | dpop_invalid | dpop_jkt_mismatch | dpop_ath_mismatch | dpop_replay_detected`.
- **`POST /api/simulate/curl-spoof`**: `{"scenario":"spoof-mint"}` or `{"scenario":"replay-stolen-token","token":"..."}` routes a curl-shaped request through the real handlers under the live policy and returns statuses, the blocking layer, and a copyable `curl` command.

## Development & Verification

```sh
npm install
npm run types
npm run check
```

`npm run check` runs `tsc --noEmit`, `node --test tests/*.test.mjs`, and `npx wrangler deploy --dry-run`.
