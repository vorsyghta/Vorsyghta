export function buildContentSecurityPolicy(nonce: string, environment: string | undefined): string {
  const development = environment === "development" || !environment;
  const apiUrl = process.env.VORSYGHTA_API_URL;
  const apiOrigin = apiUrl ? new URL(apiUrl).origin : null;
  const directives = [
    "default-src 'self'",
    "base-uri 'self'",
    ...(apiOrigin ? [`connect-src 'self' ${apiOrigin}`] : ["connect-src 'self'"]),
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
