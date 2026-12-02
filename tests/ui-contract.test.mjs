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

const appHtml = readFileSync(new URL("../public/app/index.html", import.meta.url), "utf8");
const appJs = readFileSync(new URL("../public/app/docpulse.js", import.meta.url), "utf8");
const appCss = readFileSync(new URL("../public/app/docpulse.css", import.meta.url), "utf8");

test("DocPulse /app page: back link, presets, Run Security Audit, Zero-Key Proof drawer, external module only", () => {
  assert.match(appHtml, /&larr; Protocol Explainer &amp; Anti-curl Lab \(\/\)/);
  assert.match(appHtml, />Run Security Audit</);
  assert.equal((appHtml.match(/class="dp-chip" data-preset="/g) ?? []).length, 3);
  assert.match(appHtml, /Zero-Key Proof/);
  assert.match(appHtml, /<script type="module" src="\/app\/docpulse\.js"><\/script>/);
  assert.match(appHtml, /<link rel="stylesheet" href="\/app\/docpulse\.css">/);
  assert.doesNotMatch(appHtml, /<script>|\sstyle="|\son[a-z]+="/i);
  for (const tag of appHtml.match(/<a\b[^>]*href="https?:\/\/[^"]+"[^>]*>/gi) ?? []) {
    assert.match(tag, /target="_blank"/);
    assert.match(tag, /rel="noopener noreferrer"/);
  }
  assert.match(html, /Open Real-World App: DocPulse \(\/app\) &#8599;/);
});

test("DocPulse client uses a non-extractable DPoP key, attestation, and DOM-only rendering", () => {
  assert.match(appJs, /generateKey\(\{ name: "ECDSA", namedCurve: "P-256" \}, false,/);
  assert.match(appJs, /"\/api\/session\/attest"/);
  assert.match(appJs, /Authorization: `DPoP \$\{token\}`, DPoP: proof\.jwt/);
  assert.match(appJs, /typ: "dpop\+jwt", alg: "ES256"/);
  assert.doesNotMatch(appJs, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(/);
  assert.doesNotMatch(appCss, /overflow-wrap:\s*anywhere|word-break:\s*break-all/);
  const banned = /\b(thinks|believes|knows|understands|wants|learns|remembers)\b/i;
  assert.doesNotMatch(appHtml, banned);
  assert.doesNotMatch(appJs, banned);
});
