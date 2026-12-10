"use server";

import { redirect } from "next/navigation";

import {
  onboardingEnvironmentsSchema,
  onboardingProfileSchema,
  onboardingReviewSchema,
  onboardingUseCasesSchema,
} from "@/lib/api/schemas";
import { isRole } from "@/lib/roles";
import {
  completeOnboarding,
  saveOnboarding,
  updateUserRole,
} from "@/lib/api/client";
import type { ActionState } from "@/lib/action-state";
import { requireSession } from "@/lib/session";

/** Persist a single onboarding step's data to the tenant record. */
async function persistOnboardingStep(
  sessionToken: string,
  stepKey: string,
  data: Record<string, unknown>,
): Promise<void> {
  await saveOnboarding(sessionToken, { [stepKey]: data });
}

export async function saveOnboardingProfileAction(
  _previousState: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const session = await requireSession("/onboarding/profile");
  if (session.state === "unavailable") {
    return { status: "error", message: "Identity service unavailable. Sign in again." };
  }
  const persona = formData.get("persona") as string;
  const industry = formData.get("industry") as string;
  const company_size = formData.get("company_size") as string;
  const regions = formData.get("regions") as string;
  const security_maturity = formData.get("security_maturity") as string;
  const compliance_frameworks = formData.getAll("compliance_frameworks") as string[];

  // Validate persona selection
  const validPersonas = ["viewer", "analyst", "pilot_sponsor", "admin"];
  if (!persona || !validPersonas.includes(persona)) {
    return { status: "error", message: "Select a valid role: Viewer, Analyst, Pilot Sponsor, or Admin." };
  }

  const parsed = onboardingProfileSchema.safeParse({
    industry: industry,
    company_size: company_size,
    regions: regions,
    security_maturity: security_maturity,
    compliance_frameworks: compliance_frameworks,
  });
  if (!parsed.success) {
    return { status: "error", message: "Complete every field: industry, size, regions, maturity." };
  }

  // Persist profile data to tenant record
  await persistOnboardingStep(session.token, "profile", parsed.data);
  // Persist role to UserRecord
  await updateUserRole(session.token, persona);
  redirect("/onboarding/use-cases");
}

export async function saveOnboardingUseCasesAction(
  _previousState: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const session = await requireSession("/onboarding/use-cases");
  if (session.state === "unavailable") {
    return { status: "error", message: "Identity service unavailable. Sign in again." };
  }
  const capabilities = formData.getAll("capabilities") as string[];
  const success_criteria = formData.get("success_criteria") ?? "";
  const tenant = formData.get("tenant") as string;

  if (!tenant) {
    return { status: "error", message: "Select an organization." };
  }

  const parsed = onboardingUseCasesSchema.safeParse({
    capabilities: capabilities,
    success_criteria: success_criteria,
  });
  if (!parsed.success) {
    return { status: "error", message: "Select at least one capability and a persona." };
  }

  // Persist use-cases data to tenant record
  await persistOnboardingStep(session.token, "use_cases", parsed.data);
  redirect("/onboarding/environments");
}

export async function saveOnboardingEnvironmentsAction(
  _previousState: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const session = await requireSession("/onboarding/environments");
  if (session.state === "unavailable") {
    return { status: "error", message: "Identity service unavailable. Sign in again." };
  }
  const adapter_categories = formData.getAll("adapter_categories") as string[];
  const cloud_providers = formData.getAll("cloud_providers") as string[];
  const sanctioned_targets_only = formData.get("sanctioned_targets_only") === "true";

  const parsed = onboardingEnvironmentsSchema.safeParse({
    adapter_categories: adapter_categories,
    cloud_providers: cloud_providers,
    sanctioned_targets_only: sanctioned_targets_only,
  });
  if (!parsed.success || !parsed.data.sanctioned_targets_only) {
    return { status: "error", message: "Confirm sanctioned/lab targets only to continue." };
  }

  // Persist environment intent to tenant record
  await persistOnboardingStep(session.token, "environments", parsed.data);
  redirect("/onboarding/review");
}

export async function activateOnboardingAction(
  _previousState: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const session = await requireSession("/onboarding/review");
  if (session.state === "unavailable") {
    return { status: "error", message: "Identity service unavailable. Sign in again." };
  }
  const parsed = onboardingReviewSchema.safeParse({
    terms_accepted: formData.get("terms_accepted") === "true",
    acceptable_use_accepted: formData.get("acceptable_use_accepted") === "true",
  });
  if (!parsed.success) {
    return { status: "error", message: "Accept the terms and acceptable-use policy to activate." };
  }

  // Persist activation record to tenant record
  await persistOnboardingStep(session.token, "review", {
    ...parsed.data,
    activated_at: new Date().toISOString(),
  });

  // A role may be corrected on this final step. Only apply it when it is a
  // known role and actually differs from the saved one, so a stray or missing
  // field can never downgrade or escalate an account.
  const persona = formData.get("persona");
  if (isRole(persona) && persona !== session.user.role) {
    await updateUserRole(session.token, persona);
  }

  // Mark onboarding complete in DB
  await completeOnboarding(session.token);
  // Redirect to app
  redirect("/app");
}
