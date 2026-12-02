import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  HTML_CSP,
  applyStaticAssetHeaders,
  isNoCacheAssetPath,
  resolveRequestOrigin,
} from "../src/headers.ts";
import { isOriginAllowed } from "../src/token-policy.ts";

test("HTML_CSP permits aifoc.us and localhost frame-ancestors, removes X-Frame-Options, and omits interest-cohort", () => {
  assert.match(
    HTML_CSP,
    /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/,
  );
  assert.match(HTML_CSP, /object-src 'none'/);

  const htmlRes = applyStaticAssetHeaders(
    new Response("<!doctype html>", {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "X-Frame-Options": "SAMEORIGIN",
      },
    }),
    "/",
  );
  assert.equal(htmlRes.headers.get("content-security-policy"), HTML_CSP);
  assert.equal(htmlRes.headers.get("x-frame-options"), null);
  assert.equal(htmlRes.headers.get("cache-control"), "no-cache");
  assert.equal(htmlRes.headers.get("x-content-type-options"), "nosniff");
  const permPolicy = htmlRes.headers.get("permissions-policy") ?? "";
  assert.doesNotMatch(permPolicy, /interest-cohort/i);
  assert.equal(permPolicy, "camera=(), geolocation=(), microphone=()");
});

test("index.html uses responsive @container diagram with zero <text> in <svg> and safe external links", () => {
  const html = readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
  assert.match(html, /class="diagram-card"/);
  assert.doesNotMatch(html, /<svg[\s\S]*?<text[\s>]/i);

  const externalLinks = html.match(/<a\b[^>]*href="https?:\/\/[^"]+"[^>]*>/gi) ?? [];
  assert.ok(externalLinks.length >= 6);
  for (const tag of externalLinks) {
    assert.match(tag, /target="_blank"/i, `External link missing target=_blank: ${tag}`);
    assert.match(tag, /rel="noopener noreferrer"/i, `External link missing rel=noopener noreferrer: ${tag}`);
  }
});

test("Static assets (/, /index.html, /styles.css, /app.js, /lib/*.js) return Cache-Control: no-cache", () => {
  const paths = [
    "/",
    "/index.html",
    "/styles.css",
    "/app.js",
    "/lib/syntax-highlight.js",
  ];
  for (const p of paths) {
    assert.equal(isNoCacheAssetPath(p), true, `Expected ${p} to be no-cache`);
    const res = applyStaticAssetHeaders(new Response("ok", { status: 200 }), p);
    assert.equal(res.headers.get("cache-control"), "no-cache", `Expected no-cache on ${p}`);
    assert.equal(res.headers.get("x-frame-options"), null);
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  }
});

test("resolveRequestOrigin fails closed when Origin and Referer headers are absent", () => {
  const barePost = new Request("https://keyless-browser-proxy.kinlan-test.workers.dev/api/session/mint", {
    method: "POST",
  });
  const missingOrigin = resolveRequestOrigin(barePost);
  assert.equal(missingOrigin, null);
  assert.equal(isOriginAllowed(missingOrigin), false);

  const sameOriginPost = new Request("https://keyless-browser-proxy.kinlan-test.workers.dev/api/session/mint", {
    method: "POST",
    headers: { Origin: "https://keyless-browser-proxy.kinlan-test.workers.dev" },
  });
  const resolved = resolveRequestOrigin(sameOriginPost);
  assert.equal(resolved, "https://keyless-browser-proxy.kinlan-test.workers.dev");
  assert.equal(isOriginAllowed(resolved), true);

  const refererOnlyPost = new Request("https://keyless-browser-proxy.kinlan-test.workers.dev/api/session/mint", {
    method: "POST",
    headers: { Referer: "https://aifoc.us/labs/delegated-authority/keyless-browser-proxy/" },
  });
  assert.equal(resolveRequestOrigin(refererOnlyPost), "https://aifoc.us");
});
