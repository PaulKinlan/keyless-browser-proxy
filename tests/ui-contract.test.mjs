import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
const app = readFileSync(new URL("../public/app.js", import.meta.url), "utf8");
const css = readFileSync(new URL("../public/styles.css", import.meta.url), "utf8");

test("index.html exposes the Anti-curl Spoofing Lab with 4 switches, 3 probes and a 6-row matrix", () => {
  assert.match(html, /Anti-<code>curl<\/code> Spoofing Lab: Why <code>Origin<\/code> Alone Fails vs\. Layered Defenses/);
  for (const id of ["sw-hardened-caps", "sw-dpop", "sw-attest", "sw-adaptive-pow"]) {
    assert.match(html, new RegExp(`id="${id}"`), id);
  }
  for (const id of ["btn-probe-spoof", "btn-probe-steal", "btn-probe-dpop-replay"]) {
    assert.match(html, new RegExp(`id="${id}"`), id);
  }
  const matrix = html.match(/<div class="table-wrap matrix-wrap">[\s\S]*?<\/table>/)?.[0] ?? "";
  assert.ok(matrix.length > 0, "matrix wrapped in .table-wrap");
  assert.equal((matrix.match(/<th scope="row">/g) ?? []).length, 6);
  for (const col of ["Blocks evil sites?", "Blocks <code>curl</code>?", "Blocks token theft?", "Needs login?", "Residual bypass"]) {
    assert.ok(matrix.includes(col), col);
  }
  assert.match(css, /\.defense-matrix th \{\s*white-space: nowrap;/);
  // Existing 4 quick tests stay in place.
  for (const id of ["btn-try-mint-infer", "btn-try-exhaust", "btn-try-attacks", "btn-try-falsify"]) {
    assert.match(html, new RegExp(`id="${id}"`), id);
  }
});

test("glossary links RFC 9449, RFC 9576, Turnstile, Fetch Metadata and non-extractable CryptoKey over HTTPS", () => {
  const glossary = html.match(/<details class="glossary-panel">[\s\S]*?<\/details>/)?.[0] ?? "";
  for (const href of [
    "https://www.rfc-editor.org/rfc/rfc9449",
    "https://www.rfc-editor.org/rfc/rfc9576",
    "https://developers.cloudflare.com/turnstile/",
    "https://developer.mozilla.org/en-US/docs/Glossary/Fetch_metadata_request_header",
    "https://developer.mozilla.org/en-US/docs/Web/API/CryptoKey/extractable",
  ]) {
    assert.ok(glossary.includes(href), href);
  }
});

test("client keeps strict-CSP hygiene and generates a non-extractable DPoP key", () => {
  assert.doesNotMatch(app, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(/);
  assert.doesNotMatch(html, /<script>|\sstyle="|\son[a-z]+="/i);
  assert.doesNotMatch(css, /overflow-wrap:\s*anywhere|word-break:\s*break-all/);
  assert.match(app, /generateKey\(\{ name: "ECDSA", namedCurve: "P-256" \}, false,/);
  assert.match(app, /typ: "dpop\+jwt", alg: "ES256"/);
  const banned = /\b(thinks|believes|knows|understands|wants|learns|remembers)\b/i;
  assert.doesNotMatch(html, banned);
  assert.doesNotMatch(app, banned);
});
