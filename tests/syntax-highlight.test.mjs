import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { detectLanguage, tokenizeCode } from "../public/lib/syntax-highlight.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

describe("CSP-safe syntax highlighter", () => {
  it("tokenizes JS + HTML setup snippets losslessly with expected token classes", () => {
    const sample = [
      "<!-- 1. Page HTML Setup (public/index.html) -->",
      '<form id="mint-form">',
      '  <input id="input-max-calls" type="number" value="3" required>',
      "</form>",
      "// Comparison must not misparse as an HTML tag",
      "const allowed = usedCalls < 3 && nowSec < exp;",
      'const res = await fetch("/api/session/mint", { method: "POST" });',
    ].join("\n");

    assert.equal(detectLanguage(sample), "js");
    const tokens = tokenizeCode(sample, "js");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    const types = new Set(tokens.map((t) => t.type));
    assert.ok(types.has("cm"));
    assert.ok(types.has("tag"));
    assert.ok(types.has("attr"));
    assert.ok(types.has("str"));
    assert.ok(types.has("kw"));
    assert.ok(types.has("num"));
    assert.ok(types.has("fn"));

    const expToken = tokens.find((t) => t.value.includes("exp"));
    assert.equal(expToken?.type, "plain");
  });

  it("tokenizes JSON and SQL snippets losslessly", () => {
    const jsonSample = JSON.stringify(
      {
        ok: false,
        error: "quota_exceeded",
        alg: "HS256",
        maxCalls: 3,
      },
      null,
      2,
    );
    assert.equal(detectLanguage(jsonSample), "json");
    const jsonTokens = tokenizeCode(jsonSample, "json");
    assert.equal(jsonTokens.map((t) => t.value).join(""), jsonSample);
    assert.ok(jsonTokens.some((t) => t.type === "key" && t.value === '"error"'));
    assert.ok(jsonTokens.some((t) => t.type === "deny" && t.value === '"quota_exceeded"'));
    assert.ok(jsonTokens.some((t) => t.type === "ok" && t.value === '"HS256"'));
    assert.ok(jsonTokens.some((t) => t.type === "num" && t.value === "3"));
    assert.ok(jsonTokens.some((t) => t.type === "kw" && t.value === "false"));

    const sqlSample = [
      "/* Atomic quota consumption */",
      "UPDATE session_state",
      "SET used_calls = used_calls + 1 -- increment",
      "WHERE id = 1 AND used_calls < max_calls",
      "RETURNING used_calls, max_calls;",
    ].join("\n");
    assert.equal(detectLanguage(sqlSample), "sql");
    const sqlTokens = tokenizeCode(sqlSample, "sql");
    assert.equal(sqlTokens.map((t) => t.value).join(""), sqlSample);
    assert.ok(sqlTokens.some((t) => t.type === "kw" && t.value === "UPDATE"));
    assert.ok(sqlTokens.some((t) => t.type === "cm" && t.value.startsWith("--")));
    assert.ok(sqlTokens.some((t) => t.type === "num" && t.value === "1"));
  });

  it("tokenizes HTTP wire logs losslessly", () => {
    const sample = [
      "[2026-12-01T22:00:00Z] POST /api/proxy/infer",
      "> Origin: https://aifoc.us",
      "> Authorization: Bearer eyJ.abc.def",
      "< HTTP/1.1 429 quota_exceeded",
    ].join("\n");

    assert.equal(detectLanguage(sample), "wire");
    const tokens = tokenizeCode(sample, "wire");
    assert.equal(tokens.map((t) => t.value).join(""), sample);
    assert.ok(tokens.some((t) => t.type === "hdr" && t.value === "Origin:"));
    assert.ok(tokens.some((t) => t.type === "kw" && t.value === "POST"));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === "429"));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === "quota_exceeded"));
  });

  it("keeps client code, worker, and HTML free of unsafe HTML/script sinks", () => {
    const files = [
      "public/lib/syntax-highlight.js",
      "public/app.js",
      "src/token-policy.ts",
      "src/headers.ts",
      "src/worker.ts",
    ];
    const sinkRe =
      /\b(innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|createContextualFragment|document\.write)\b|\beval\s*\(|\bnew\s+Function\b|\bsrcdoc\s*=/;

    for (const relPath of files) {
      const src = fs.readFileSync(path.join(root, relPath), "utf8");
      assert.equal(sinkRe.test(src), false, `Unsafe sink found in ${relPath}`);
    }

    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, "Inline <script> found");
    assert.equal(/\son[a-z]+\s*=/i.test(html), false, "Inline event handler attribute found");
    assert.equal(/\bsrcdoc\s*=/i.test(html), false, "srcdoc attribute found");
  });
});
