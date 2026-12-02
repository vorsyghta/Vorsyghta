/**
 * Content Security Policy construction.
 *
 * `connect-src` must list every origin the browser is allowed to fetch. The
 * browser uses NEXT_PUBLIC_VORSYGHTA_API_URL (the client-facing origin), while
 * server components use VORSYGHTA_API_URL (the server-to-server origin). These
 * can differ — `localhost` and `127.0.0.1` are distinct CSP origins — so both
 * are emitted. Without this, client-side fetches are blocked by the CSP even
 * though the server-to-server path works.
 */
export function buildContentSecurityPolicy(nonce: string, environment: string | undefined): string {
  const development = environment === "development" || !environment;

  const origins: Record<string, true> = { "'self'": true };
  for (const raw of [
    process.env.NEXT_PUBLIC_VORSYGHTA_API_URL,
    process.env.VORSYGHTA_API_URL,
  ]) {
    if (!raw) continue;
    try {
      origins[new URL(raw.trim()).origin] = true;
    } catch {
      // Ignore a malformed URL rather than emitting an invalid CSP directive.
    }
  }

  const connectSrc = Object.keys(origins).join(" ");

  const directives = [
    "default-src 'self'",
    "base-uri 'self'",
    `connect-src ${connectSrc}`,
    "font-src 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "frame-src 'none'",
    "img-src 'self' data:",
    "object-src 'none'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${development ? " 'unsafe-eval'" : ""}`,
    `style-src 'self' 'unsafe-inline'${development ? "" : ` 'nonce-${nonce}'`}`,
  ];
  if (!development) directives.push("upgrade-insecure-requests");
  return directives.join("; ");
}