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

## Development & Verification

```sh
npm install
npm run types
npm run check
```

`npm run check` runs `tsc --noEmit`, `node --test tests/*.test.mjs`, and `npx wrangler deploy --dry-run`.
