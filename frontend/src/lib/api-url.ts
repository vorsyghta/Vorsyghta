/**
 * Client-safe API URL resolution.
 *
 * VORSYGHTA_API_URL is not exposed to the browser (no NEXT_PUBLIC_ prefix).
 * This module provides the client-safe equivalent so client components never
 * hardcode localhost:8001.
 */

export function getClientApiUrl(): string {
  const url = process.env.NEXT_PUBLIC_VORSYGHTA_API_URL;
  if (!url) {
    throw new Error(
      "NEXT_PUBLIC_VORSYGHTA_API_URL is required for client-side API calls",
    );
  }
  return url.replace(/\/$/, "");
}
