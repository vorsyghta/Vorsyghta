/**
 * Role model shared by onboarding and the authenticated app.
 *
 * Roles are the API's RBAC enum, not a display-only concept: the value chosen
 * here is persisted to the user record and drives which navigation and actions
 * the app surfaces. Keep this in sync with the API's Role enum
 * (`vorsyghta/security/rbac.py`).
 */

export const ROLES = {
  VIEWER: "viewer",
  ANALYST: "analyst",
  PILOT_SPONSOR: "pilot_sponsor",
  ADMIN: "admin",
} as const;

export type Role = (typeof ROLES)[keyof typeof ROLES];

export const ROLE_VALUES: readonly Role[] = [
  ROLES.VIEWER,
  ROLES.ANALYST,
  ROLES.PILOT_SPONSOR,
  ROLES.ADMIN,
];

export const ROLE_LABELS: Record<Role, string> = {
  viewer: "Viewer / Stakeholder",
  analyst: "Security Analyst",
  pilot_sponsor: "Pilot Sponsor / Approver",
  admin: "System Administrator",
};

/** One-line capability summary, shown wherever a role is explained. */
export const ROLE_SUMMARIES: Record<Role, string> = {
  viewer: "Read findings, exercises, and disclosures. No new attacks or deployments.",
  analyst: "Run exercises and threat hunts, triage findings, and export evidence.",
  pilot_sponsor: "Approve engagements and review evidence. Start and authorise work.",
  admin: "Full access including identity, billing, and environment configuration.",
};

export function isRole(value: unknown): value is Role {
  return typeof value === "string" && (ROLE_VALUES as readonly string[]).includes(value);
}