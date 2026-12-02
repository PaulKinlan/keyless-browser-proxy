export const HTML_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

export function isNoCacheAssetPath(pathname: string): boolean {
  return (
    pathname === "/" ||
    pathname === "/index.html" ||
    pathname === "/styles.css" ||
    pathname === "/app.js" ||
    pathname === "/app" ||
    pathname === "/app/" ||
    (pathname.startsWith("/app/") && (pathname.endsWith(".js") || pathname.endsWith(".css") || pathname.endsWith(".html"))) ||
    (pathname.startsWith("/lib/") && pathname.endsWith(".js"))
  );
}

/**
 * Resolves the caller's Origin from Origin or Referer headers only.
 * Returns null when both are absent so missing-origin POSTs fail closed with 403 origin_denied.
 */
export function resolveRequestOrigin(request: Request): string | null {
  const originHeader = request.headers.get("Origin");
  if (originHeader !== null) {
    const trimmed = originHeader.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  const refererHeader = request.headers.get("Referer");
  if (refererHeader) {
    try {
      return new URL(refererHeader).origin;
    } catch {
      return null;
    }
  }
  return null;
}

export function applyStaticAssetHeaders(
  response: Response,
  pathname: string,
  method = "GET",
): Response {
  const headers = new Headers(response.headers);
  const contentType = headers.get("Content-Type") ?? "";
  const isHtml =
    pathname === "/" ||
    pathname === "/index.html" ||
    pathname === "/app" ||
    pathname === "/app/" ||
    contentType.includes("text/html");

  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.delete("X-Frame-Options");

  if (isHtml) {
    headers.set("Content-Security-Policy", HTML_CSP);
    headers.set("Permissions-Policy", "camera=(), geolocation=(), microphone=()");
    headers.set("Cache-Control", "no-cache");
  } else if (isNoCacheAssetPath(pathname)) {
    headers.set("Cache-Control", "no-cache");
  }

  return new Response(method === "HEAD" ? null : response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
