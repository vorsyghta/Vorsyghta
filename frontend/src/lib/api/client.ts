
import { z } from "zod";

import {
  attackStatsSchema,
  billingOfferSchema,
  billingStatusSchema,
  currentUserSchema,
  disclosureListSchema,
  domainPayloadSchemaZod as DomainPayloadSchema,
  exerciseListSchema,
  findingListSchema,
  healthSchema,
  hostedUrlSchema,
  ingestAllResponseSchemaZod as IngestAllResponseSchema,
  jvmHypothesisSchemaZod as JvmHypothesisSchema,
  onboardingDataSchema,
  registrationResponseSchema,
  templateCatalogSchema,
  templateDetailSchema,
  threatActorSchema,
  threatCampaignSchema,
  threatIndicatorSchema,
  threatTtpSchema,
  tokenResponseSchema,
  toolUsageListSchema,
} from "@/lib/api/schemas";
import type { ThreatIntelLists } from "@/lib/api/schemas";
import {
  MAX_API_RESPONSE_BYTES,
  readBoundedBody,
} from "@/lib/api/http";
import { getClientApiUrl } from "@/lib/api-url";
import type { RegistrationInput } from "@/lib/registration";

const REQUEST_TIMEOUT_MS = 6_000;
const BILLING_MUTATION_TIMEOUT_MS = 35_000;

export type ApiFailureKind =
  | "unauthorized"
  | "forbidden"
  | "not-found"
  | "conflict"
  | "unavailable"
  | "invalid-response"
  | "request-failed";

export type ApiResult<T> =
  | { ok: true; data: T }
  | { ok: false; kind: ApiFailureKind; status: number | null };

type RequestOptions = {
  method?: "GET" | "POST" | "PATCH";
  token?: string;
  body?: URLSearchParams;
  json?: unknown;
  timeoutMs?: number;
};

function resolveApiUrl(path: string): URL {
  const base = getClientApiUrl();
  return new URL(path.replace(/^\//, ""), base);
}


function failureForStatus(status: number): ApiFailureKind {
  if (status === 401) return "unauthorized";
  if (status === 403) return "forbidden";
  if (status === 404) return "not-found";
  if (status === 409) return "conflict";
  if (status >= 500) return "unavailable";
  return "request-failed";
}

async function parseResponse<T>(response: Response, schema: z.ZodType<T>): Promise<ApiResult<T>> {
  const body = await readBoundedBody(response, MAX_API_RESPONSE_BYTES);
  if (!body.ok) {
    return { ok: false, kind: "invalid-response", status: response.status };
  }

  try {
    const parsed = schema.safeParse(JSON.parse(body.text));
    return parsed.success
      ? { ok: true, data: parsed.data }
      : { ok: false, kind: "invalid-response", status: response.status };
  } catch {
    return { ok: false, kind: "invalid-response", status: response.status };
  }
}

async function apiRequest<T>(
  path: string,
  schema: z.ZodType<T>,
  options: RequestOptions = {},
): Promise<ApiResult<T>> {
  const headers = new Headers({ Accept: "application/json" });
  if (options.token) headers.set("Authorization", `Bearer ${options.token}`);
  if (options.body instanceof URLSearchParams) headers.set("Content-Type", "application/x-www-form-urlencoded");
  if (options.json !== undefined) headers.set("Content-Type", "application/json");

  try {
    const response = await fetch(resolveApiUrl(path), {
      method: options.method ?? "GET",
      headers,
      body: options.json === undefined ? options.body : JSON.stringify(options.json),
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(options.timeoutMs ?? REQUEST_TIMEOUT_MS),
    });
    if (!response.ok) {
      if (response.body !== null) {
        await Promise.allSettled([response.body.cancel("Non-success API response")]);
      }
      return { ok: false, kind: failureForStatus(response.status), status: response.status };
    }
    return await parseResponse(response, schema);
  } catch (err: any) {
    const isTimeout = err?.name === "TimeoutError" || err?.name === "AbortError";
    return { ok: false, kind: isTimeout ? "unavailable" : "request-failed", status: null };
  }
}

export async function authenticate(username: string, password: string) {
  const body = new URLSearchParams({ email: username, password });
  return apiRequest("/auth/token/", tokenResponseSchema, { method: "POST", body });
}
export function registerAccount(input: RegistrationInput) {
  return apiRequest("/auth/register/", registrationResponseSchema, {
    method: "POST",
    json: input,
  });
}

export function fetchCurrentUser(token: string) {
  return apiRequest("/auth/me/", currentUserSchema, { token });
}


export function fetchBillingOffer() {
  return apiRequest("/api/billing/offer", billingOfferSchema);
}

export function fetchBillingStatus(token: string) {
  return apiRequest("/api/billing/status", billingStatusSchema, { token });
}

export function createCheckoutSession(token: string) {
  return apiRequest("/api/billing/checkout-session", hostedUrlSchema, {
    method: "POST",
    token,
    timeoutMs: BILLING_MUTATION_TIMEOUT_MS,
  });
}

export function createPortalSession(token: string) {
  return apiRequest("/api/billing/portal-session", hostedUrlSchema, {
    method: "POST",
    token,
    timeoutMs: BILLING_MUTATION_TIMEOUT_MS,
  });
}

export function fetchHealth() {
  return apiRequest("/health/", healthSchema);
}

export function fetchAttackStats(token: string) {
  return apiRequest("/api/attack-tracking/stats", attackStatsSchema, { token });
}

export function fetchRecentToolUsage(token: string) {
  return apiRequest("/api/attack-tracking/tool-usage?limit=8", toolUsageListSchema, { token });
}

export async function fetchThreatIntel(token: string): Promise<ApiResult<ThreatIntelLists>> {
  const limit = "50";
  const [actors, campaigns, indicators, ttps] = await Promise.all([
    apiRequest(`/api/threat-intel/actors?limit=${limit}`, z.array(threatActorSchema).max(200), { token }),
    apiRequest(`/api/threat-intel/campaigns?limit=${limit}`, z.array(threatCampaignSchema).max(200), { token }),
    apiRequest(`/api/threat-intel/indicators?limit=${limit}`, z.array(threatIndicatorSchema).max(200), { token }),
    apiRequest(`/api/threat-intel/ttps?limit=${limit}`, z.array(threatTtpSchema).max(200), { token }),
  ]);

  const parts = { actors, campaigns, indicators, ttps };

  const data = {
    actors: "actors" in parts && parts.actors.ok ? parts.actors.data : [],
    campaigns: "campaigns" in parts && parts.campaigns.ok ? parts.campaigns.data : [],
    indicators: "indicators" in parts && parts.indicators.ok ? parts.indicators.data : [],
    ttps: "ttps" in parts && parts.ttps.ok ? parts.ttps.data : [],
  };
  return { ok: true, data };
}
export async function fetchThreatIntel(token: string): Promise<ApiResult<ThreatIntelLists>> {
  const limit = "50";
  const [actors, campaigns, indicators, ttps] = await Promise.all([
    apiRequest(`/api/threat-intel/actors?limit=${limit}`, z.array(threatActorSchema).max(200), { token }),
    apiRequest(`/api/threat-intel/campaigns?limit=${limit}`, z.array(threatCampaignSchema).max(200), { token }),
    apiRequest(`/api/threat-intel/indicators?limit=${limit}`, z.array(threatIndicatorSchema).max(200), { token }),
    apiRequest(`/api/threat-intel/ttps?limit=${limit}`, z.array(threatTtpSchema).max(200), { token }),
  ]);

  const parts = { actors, campaigns, indicators, ttps };

  const data = {
    actors: "actors" in parts && parts.actors.ok ? parts.actors.data : [],
    campaigns: "campaigns" in parts && parts.campaigns.ok ? parts.campaigns.data : [],
    indicators: "indicators" in parts && parts.indicators.ok ? parts.indicators.data : [],
    ttps: "ttps" in parts && parts.ttps.ok ? parts.ttps.data : [],
  };
  return { ok: true, data };
}

export async function fetchVulnerabilityFeed(
  token: string,
  view: "recent" | "exploited" | "epss" = "recent",
  limit: number = 100,
  days?: number
): Promise<ApiResult<{ view: string; total: number; records: any[] }>> {
  const params = new URLSearchParams({ view, limit: String(limit) });
  if (days) params.set("days", String(days));
  return apiRequest(
    `/api/threat-intel/feed?${params.toString()}`,
    vulnerabilityFeedResponseSchema,
    { token },
  );
}

export async function fetchFeedStats(token: string): Promise<ApiResult<any>> {
  return apiRequest("/api/threat-intel/feed/stats", feedStatsSchema, { token });
}

export async function refreshThreatFeed(token: string, days: number = 7): Promise<ApiResult<any>> {
  return apiRequest(
    `/api/threat-intel/feed?refresh=1&days=${days}`,
    z.object({
      view: z.string(),
      total: z.number(),
      records: z.array(z.any()),
    }),
    { token, method: "GET" },
  );
}
export function fetchRealtimeIngest(token: string) {
export function fetchRealtimeIngest(token: string) {
  return apiRequest("/api/realtime/ingest", IngestAllResponseSchema, { token });
}

export function fetchRealtimeStatus(token: string) {
  return apiRequest("/api/realtime/status", IngestAllResponseSchema, { token });
}

export function fetchRealtimeDomain(token: string, domain: string) {
  return apiRequest(`/api/realtime/${encodeURIComponent(domain)}`, DomainPayloadSchema, { token });
}

export function fetchRealtimeJvmHypotheses(token: string) {
  return apiRequest("/api/realtime/jvm-hypotheses", z.array(JvmHypothesisSchema).max(200), { token });
}

export function fetchRealtimeJvmIngest(token: string) {
  return apiRequest("/api/realtime/jvm-hypotheses/ingest", z.object({
    hypotheses: z.array(JvmHypothesisSchema).max(200),
    count: z.number().int().nonnegative(),
    source: z.string(),
  }), { token, method: "POST" });
}

export function fetchTemplateCatalog(token: string) {
  return apiRequest("/api/templates/", templateCatalogSchema, { token });
}

export function fetchTemplateDetail(token: string, category: string, name: string) {
  return apiRequest(
    `/api/templates/${encodeURIComponent(category)}/${encodeURIComponent(name)}`,
    templateDetailSchema,
    { token },
  );
}

export function fetchFindings(token: string, limit = 50) {
  return apiRequest(
    `/api/attack-tracking/sequences?limit=${encodeURIComponent(String(limit))}`,
    findingListSchema,
    { token },
  );
}


export function fetchExercises(token: string) {
  return apiRequest("/api/exercises/runs/", exerciseListSchema, { token });
}

export function fetchDisclosures(token: string) {
  return apiRequest("/api/disclosures", disclosureListSchema, { token });
}

export function updateUserRole(token: string, role: string) {
  return apiRequest("/auth/update-role", z.object({ message: z.string() }), {
    method: "POST",
    token,
    json: { role },
  });
}

export function completeOnboarding(token: string) {
  return apiRequest("/auth/complete-onboarding/", z.object({ message: z.string() }), {
    method: "POST",
    token,
  });
}
export function fetchOnboarding(token: string) {
  return apiRequest("/auth/onboarding/", onboardingDataSchema, { token });
}

export function saveOnboarding(token: string, data: unknown) {
  return apiRequest("/auth/onboarding/", onboardingDataSchema, {
    method: "PATCH",
    token,
    json: data,
  });
}

export function verifyEmail(token: string) {
  return apiRequest("/auth/verify-email/", z.object({ verified: z.boolean() }), {
    method: "POST",
    json: { token },
  });
}


// Duplicate definitions removed - kept Django /auth/ paths above


