import { beforeEach, describe, expect, it, vi } from "vitest";

import type { ActionState } from "@/lib/action-state";
import { completeOnboarding, saveOnboarding, updateUserRole } from "@/lib/api/client";
import type { ApiResult } from "@/lib/api/client";
import { requireSession } from "@/lib/session";
import type { OnboardingData } from "@/lib/api/schemas";
import type { Role } from "@/lib/roles";
import { redirect } from "next/navigation";

import {
  activateOnboardingAction,
  saveOnboardingEnvironmentsAction,
  saveOnboardingProfileAction,
  saveOnboardingUseCasesAction,
} from "./onboarding";

// Every server dependency is replaced before the module under test runs:
// without these the real code executes and throws on the required
// NEXT_PUBLIC_VORSYGHTA_API_URL before any assertion is reached.
vi.mock("@/lib/session", () => ({
  requireSession: vi.fn(),
}));

vi.mock("@/lib/api/client", () => ({
  updateUserRole: vi.fn(),
  saveOnboarding: vi.fn(),
  completeOnboarding: vi.fn(),
}));

vi.mock("next/navigation", () => ({
  redirect: vi.fn(),
}));

const mockRequireSession = vi.mocked(requireSession);
const mockSaveOnboarding = vi.mocked(saveOnboarding);
const mockCompleteOnboarding = vi.mocked(completeOnboarding);
const mockUpdateUserRole = vi.mocked(updateUserRole);
const mockRedirect = vi.mocked(redirect);

function authenticatedSession(role: Role = "viewer") {
  return {
    state: "authenticated" as const,
    token: "test-token",
    user: {
      user_id: "user-1",
      tenant_id: "tenant-1",
      role,
      onboarding_complete: false,
    },
  };
}

function profileForm(overrides: Record<string, string> = {}) {
  const form = new FormData();
  form.append("persona", "analyst");
  form.append("industry", "Technology");
  form.append("company_size", "51-200");
  form.append("regions", "NA");
  form.append("security_maturity", "managed");
  for (const [key, value] of Object.entries(overrides)) form.set(key, value);
  return form;
}

describe("onboarding actions", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockRequireSession.mockResolvedValue(authenticatedSession());
    const okResult = <T,>(data: T) => ({ ok: true, data }) as ApiResult<T>;
    mockSaveOnboarding.mockResolvedValue(okResult({} as unknown as OnboardingData));
    mockCompleteOnboarding.mockResolvedValue(okResult({ message: "ok" }));
    mockUpdateUserRole.mockResolvedValue(okResult({ message: "ok" }));
    mockRedirect.mockImplementation((url) => {
      throw new Error(`redirect:${url}`);
    });
  });

  describe("saveOnboardingProfileAction", () => {
    it("persists the step and the role, then advances to use-cases", async () => {
      await expect(
        saveOnboardingProfileAction({} as ActionState, profileForm()),
      ).rejects.toThrow("redirect:/onboarding/use-cases");

      expect(mockSaveOnboarding).toHaveBeenCalledTimes(1);
      expect(mockSaveOnboarding).toHaveBeenCalledWith(
        "test-token",
        expect.objectContaining({
          profile: expect.objectContaining({ industry: "Technology" }),
        }),
      );
      expect(mockUpdateUserRole).toHaveBeenCalledWith("test-token", "analyst");
      expect(mockRedirect).toHaveBeenCalledWith("/onboarding/use-cases");
    });

    it("rejects an invalid persona before persisting anything", async () => {
      const result = await saveOnboardingProfileAction(
        {} as ActionState,
        profileForm({ persona: "invalid_role" }),
      );

      expect(result.status).toBe("error");
      expect(result.message).toContain("Select a valid role");
      expect(mockSaveOnboarding).not.toHaveBeenCalled();
      expect(mockUpdateUserRole).not.toHaveBeenCalled();
    });

    it("requires every profile field", async () => {
      const result = await saveOnboardingProfileAction(
        {} as ActionState,
        profileForm({ industry: "" }),
      );

      expect(result.status).toBe("error");
      expect(mockSaveOnboarding).not.toHaveBeenCalled();
    });

    it("reports an identity-service outage without persisting", async () => {
      mockRequireSession.mockResolvedValue({ state: "unavailable" });

      const result = await saveOnboardingProfileAction(
        {} as ActionState,
        profileForm(),
      );

      expect(result).toEqual({
        status: "error",
        message: "Identity service unavailable. Sign in again.",
      });
      expect(mockSaveOnboarding).not.toHaveBeenCalled();
    });
  });

  describe("saveOnboardingUseCasesAction", () => {
    function useCasesForm() {
      const form = new FormData();
      form.append("capabilities", "colour_teams");
      form.append("success_criteria", "detect a lab intrusion");
      form.append("tenant", "acme");
      return form;
    }

    it("persists use-cases and advances to environments", async () => {
      await expect(
        saveOnboardingUseCasesAction({} as ActionState, useCasesForm()),
      ).rejects.toThrow("redirect:/onboarding/environments");

      expect(mockSaveOnboarding).toHaveBeenCalledWith(
        "test-token",
        expect.objectContaining({ use_cases: expect.any(Object) }),
      );
      expect(mockRedirect).toHaveBeenCalledWith("/onboarding/environments");
    });

    it("requires an organization and a capability", async () => {
      const result = await saveOnboardingUseCasesAction(
        {} as ActionState,
        new FormData(),
      );

      expect(result.status).toBe("error");
      expect(mockSaveOnboarding).not.toHaveBeenCalled();
    });
  });

  describe("saveOnboardingEnvironmentsAction", () => {
    function environmentsForm(sanctioned: string) {
      const form = new FormData();
      form.append("adapter_categories", "containers");
      form.append("cloud_providers", "azure");
      form.append("sanctioned_targets_only", sanctioned);
      return form;
    }

    it("persists environments and advances to review", async () => {
      await expect(
        saveOnboardingEnvironmentsAction({} as ActionState, environmentsForm("true")),
      ).rejects.toThrow("redirect:/onboarding/review");

      expect(mockSaveOnboarding).toHaveBeenCalledTimes(1);
      expect(mockRedirect).toHaveBeenCalledWith("/onboarding/review");
    });

    it("blocks activation when sanctioned targets are not confirmed", async () => {
      const result = await saveOnboardingEnvironmentsAction(
        {} as ActionState,
        environmentsForm("false"),
      );

      expect(result.status).toBe("error");
      expect(result.message).toContain("sanctioned/lab targets only");
      expect(mockSaveOnboarding).not.toHaveBeenCalled();
    });
  });

  describe("activateOnboardingAction", () => {
    function activationForm(extra: Record<string, string> = {}) {
      const form = new FormData();
      form.append("terms_accepted", "true");
      form.append("acceptable_use_accepted", "true");
      for (const [key, value] of Object.entries(extra)) form.append(key, value);
      return form;
    }

    it("requires terms and acceptable-use acceptance", async () => {
      const result = await activateOnboardingAction(
        {} as ActionState,
        new FormData(),
      );

      expect(result.status).toBe("error");
      expect(result.message).toContain("terms and acceptable-use policy");
      expect(mockCompleteOnboarding).not.toHaveBeenCalled();
    });

    it("completes onboarding and enters the app", async () => {
      await expect(
        activateOnboardingAction({} as ActionState, activationForm()),
      ).rejects.toThrow("redirect:/app");

      expect(mockCompleteOnboarding).toHaveBeenCalledWith("test-token");
      expect(mockRedirect).toHaveBeenCalledWith("/app");
    });

    it("applies a role change made during review", async () => {
      await expect(
        activateOnboardingAction(
          {} as ActionState,
          activationForm({ persona: "admin" }),
        ),
      ).rejects.toThrow("redirect:/app");

      expect(mockUpdateUserRole).toHaveBeenCalledWith("test-token", "admin");
    });
  });
});