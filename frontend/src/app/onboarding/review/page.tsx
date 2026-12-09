import type { Metadata } from "next";
import Link from "next/link";
import { redirect } from "next/navigation";

import { activateOnboardingAction } from "@/actions/onboarding";
import { OnboardingForm } from "@/components/onboarding-form";
import { fetchCurrentUser, fetchBillingStatus } from "@/lib/api/client";
import { hasProductAccess } from "@/lib/billing";
import { ROLE_LABELS, ROLE_SUMMARIES, ROLES, ROLE_VALUES } from "@/lib/roles";
import { requireSession } from "@/lib/session";
import { OnboardingStepNav } from "@/components/onboarding-step-nav";

export const metadata: Metadata = {
  title: "Onboarding — review and activate",
  description: "Review your answers, accept the terms, and enter the workspace.",
  robots: { index: false, follow: false },
};

export const dynamic = "force-dynamic";

export default async function OnboardingReviewPage() {
  const session = await requireSession("/onboarding/review");
  if (session.state === "unavailable") redirect("/sign-in?next=%2Fonboarding%2Freview");
  const billing = await fetchBillingStatus(session.token);
  if (!billing.ok && (billing.kind === "unauthorized" || billing.kind === "forbidden")) redirect("/sign-in?next=%2Fonboarding%2Freview");
  if (!billing.ok || !hasProductAccess(billing.data)) redirect("/start-trial?reason=not-entitled");

  // Fetch current user to get tenant context
  let userContext: {
    tenant_id: string;
    role: string;
    organization: string;
  } | null = null;
  try {
    const user = await fetchCurrentUser(session.token);
    if (user.ok) {
      userContext = {
        tenant_id: user.data.tenant_id,
        role: user.data.role,
        organization: user.data.tenant?.name || "Your Organization",
      };
    }
  } catch (error) {
    // Non-fatal: the review step still renders, just without the tenant banner.
    console.error("Failed to load workspace context:", error);
  }

  return (
    <main className="app-main onboarding-main" id="main-content">
      <OnboardingStepNav current={4} />
      <div className="app-page-heading onboarding-heading">
        <div>
          <p className="eyebrow">Onboarding · step 4 of 5</p>
          <h1>Review & activate</h1>
          <p>Your answers are saved to your tenant. Accept the terms to enter the workspace.</p>
        </div>
      </div>
      <section className="data-panel onboarding-panel">
        <ul className="onboarding-summary">
          <li>Role selection saved and persisting.</li>
          <li>Organization profile captured for compliance mapping.</li>
          <li>Use cases and capabilities configured for assessment scoping.</li>
          <li>Environment intent recorded for digital-twin ingestion.</li>
        </ul>
        <OnboardingForm action={activateOnboardingAction} submitLabel="Activate workspace">
          <fieldset className="onboarding-field">
            <legend>Confirm your role</legend>
            <p className="onboarding-field__hint">
              You chose this on step 1. Change it here if it was wrong — it decides what the
              workspace lets you do.
            </p>
            <div className="onboarding-choices-grid">
              {ROLE_VALUES.map((role) => (
                <label className="onboarding-choice onboarding-choice--card" key={role}>
                  <input
                    type="radio"
                    name="persona"
                    value={role}
                    required
                    defaultChecked={role === (userContext?.role ?? ROLES.VIEWER)}
                  />
                  <span>
                    <strong>{ROLE_LABELS[role]}</strong>
                    <small>{ROLE_SUMMARIES[role]}</small>
                  </span>
                </label>
              ))}
            </div>
          </fieldset>
          <fieldset className="onboarding-field onboarding-field--required">
            <legend>Acceptance</legend>
            <label className="onboarding-choice">
              <input type="checkbox" name="terms_accepted" value="true" required />
              <span>I accept the <Link href="/legal/terms">terms of service</Link> and <Link href="/legal/privacy">privacy notice</Link>.</span>
            </label>
            <label className="onboarding-choice">
              <input type="checkbox" name="acceptable_use_accepted" value="true" required />
              <span>I accept the <Link href="/legal/acceptable-use">acceptable-use policy</Link>: authorized targets only.</span>
            </label>
          </fieldset>
          <p className="onboarding-skip">
            <Link className="button button--small button--outline-dark" href="/onboarding/environments">Back</Link>
          </p>
        </OnboardingForm>
      </section>
      {userContext && (
        <div className="onboarding-tenant-context">
          <p className="panel-footnote">
            Welcome to the Vorsyghta workspace, <strong>{userContext.organization}</strong>
            ({userContext.tenant_id.substring(0, 8)}…).
          </p>
        </div>
      )}
    </main>
  );
}