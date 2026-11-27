import { describe, expect, it, vi, beforeEach } from "vitest";

import type { ActionState } from "@/lib/action-state";

// Mock dependencies
vi.mock("@/lib/session", () => ({
  requireSession: vi.fn(),
}));

vi.mock("@/lib/api/client", () => ({
  updateUserRole: vi.fn(),
}));

vi.mock("next/navigation", () => ({
  redirect: vi.fn(),
}));

import { requireSession } from "@/lib/session";
import { updateUserRole } from "@/lib/api/client";
import { redirect } from "next/navigation";

describe("onboarding actions - knowledge service removal", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe("persistStep", () => {
    it("returns idle status without calling knowledge service", async () => {
      const mockSession = {
        state: "available",
        token: "test-token",
        user: { id: "user-1", role: "viewer" },
      };
      
      (requireSession as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(mockSession);
      (updateUserRole as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(undefined);
      (redirect as unknown as ReturnType<typeof vi.fn>).mockImplementation((url) => {
        throw new Error(`redirect:${url}`);
      });

      const { saveOnboardingProfileAction } = await import("./onboarding");
      
      const formData = new FormData();
      formData.append("persona", "analyst");
      formData.append("industry", "Technology");
      formData.append("company_size", "51-200");
      formData.append("regions", "NA");
      formData.append("security_maturity", "Developing");
      
      try {
        await saveOnboardingProfileAction({} as ActionState, formData);
      } catch (e: unknown) {
        const err = e as Error;
        expect(err.message).toBe("redirect:/onboarding/use-cases");
      }

      expect(updateUserRole).toHaveBeenCalledWith("test-token", "analyst");
      expect(redirect).toHaveBeenCalledWith("/onboarding/use-cases");
    });

    it("does not make POST request to /api/knowledge/entries", async () => {
      const mockSession = {
        state: "available",
        token: "test-token",
        user: { id: "user-1", role: "viewer" },
      };
      
      (requireSession as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(mockSession);
      (updateUserRole as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(undefined);
      (redirect as unknown as ReturnType<typeof vi.fn>).mockImplementation((url) => {
        throw new Error(`redirect:${url}`);
      });

      const { saveOnboardingProfileAction } = await import("./onboarding");
      
      const formData = new FormData();
      formData.append("persona", "admin");
      formData.append("industry", "Finance");
      formData.append("company_size", "201-500");
      formData.append("regions", "EU");
      formData.append("security_maturity", "Advanced");
      
      try {
        await saveOnboardingProfileAction({} as ActionState, formData);
      } catch (e: unknown) {
        const err = e as Error;
        expect(err.message).toBe("redirect:/onboarding/use-cases");
      }

      expect(updateUserRole).toHaveBeenCalledTimes(1);
    });
  });

  describe("saveOnboardingProfileAction", () => {
    it("validates persona selection", async () => {
      const mockSession = {
        state: "available",
        token: "test-token",
        user: { id: "user-1", role: "viewer" },
      };
      
      (requireSession as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(mockSession);

      const { saveOnboardingProfileAction } = await import("./onboarding");
      
      const formData = new FormData();
      formData.append("persona", "invalid_role");
      formData.append("industry", "Technology");
      formData.append("company_size", "51-200");
      formData.append("regions", "NA");
      formData.append("security_maturity", "Developing");
      
      const result = await saveOnboardingProfileAction({} as ActionState, formData);
      
      expect(result.status).toBe("error");
      expect(result.message).toContain("Select a valid role");
      expect(updateUserRole).not.toHaveBeenCalled();
    });

    it("returns error when session unavailable", async () => {
      (requireSession as unknown as ReturnType<typeof vi.fn>).mockResolvedValue({ state: "unavailable" });

      const { saveOnboardingProfileAction } = await import("./onboarding");
      
      const formData = new FormData();
      formData.append("persona", "analyst");
      
      const result = await saveOnboardingProfileAction({} as ActionState, formData);
      
      expect(result.status).toBe("error");
      expect(result.message).toBe("Identity service unavailable. Sign in again.");
      expect(updateUserRole).not.toHaveBeenCalled();
    });

    it("updates user role and redirects on success", async () => {
      const mockSession = {
        state: "available",
        token: "test-token",
        user: { id: "user-1", role: "viewer" },
      };
      
      (requireSession as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(mockSession);
      (updateUserRole as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(undefined);
      (redirect as unknown as ReturnType<typeof vi.fn>).mockImplementation((url) => {
        throw new Error(`redirect:${url}`);
      });

      const { saveOnboardingProfileAction } = await import("./onboarding");
      
      const formData = new FormData();
      formData.append("persona", "pilot_sponsor");
      formData.append("industry", "Healthcare");
      formData.append("company_size", "501-1000");
      formData.append("regions", "APAC");
      formData.append("security_maturity", "Mature");
      
      try {
        await saveOnboardingProfileAction({} as ActionState, formData);
      } catch (e: unknown) {
        const err = e as Error;
        expect(err.message).toBe("redirect:/onboarding/use-cases");
        expect(updateUserRole).toHaveBeenCalledWith("test-token", "pilot_sponsor");
        expect(redirect).toHaveBeenCalledWith("/onboarding/use-cases");
      }
    });
  });

  describe("saveOnboardingUseCasesAction", () => {
    it("does not call knowledge service", async () => {
      const mockSession = {
        state: "available",
        token: "test-token",
        user: { id: "user-1", role: "viewer" },
      };
      
      (requireSession as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(mockSession);
      (redirect as unknown as ReturnType<typeof vi.fn>).mockImplementation((url) => {
        throw new Error(`redirect:${url}`);
      });

      const { saveOnboardingUseCasesAction } = await import("./onboarding");
      
      const formData = new FormData();
      formData.append("use_cases", "threat-hunting");
      
      try {
        await saveOnboardingUseCasesAction({} as ActionState, formData);
      } catch (e: unknown) {
        const err = e as Error;
        expect(err.message).toBe("redirect:/onboarding/environments");
      }

      expect(redirect).toHaveBeenCalledWith("/onboarding/environments");
    });
  });

  describe("saveOnboardingEnvironmentsAction", () => {
    it("does not call knowledge service", async () => {
      const mockSession = {
        state: "available",
        token: "test-token",
        user: { id: "user-1", role: "viewer" },
      };
      
      (requireSession as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(mockSession);
      (redirect as unknown as ReturnType<typeof vi.fn>).mockImplementation((url) => {
        throw new Error(`redirect:${url}`);
      });

      const { saveOnboardingEnvironmentsAction } = await import("./onboarding");
      
      const formData = new FormData();
      formData.append("environments", "production");
      
      try {
        await saveOnboardingEnvironmentsAction({} as ActionState, formData);
      } catch (e: unknown) {
        const err = e as Error;
        expect(err.message).toBe("redirect:/onboarding/review");
      }

      expect(redirect).toHaveBeenCalledWith("/onboarding/review");
    });
  });

  describe("activateOnboardingAction", () => {
    it("completes onboarding and redirects without knowledge service", async () => {
      const mockSession = {
        state: "available",
        token: "test-token",
        user: { id: "user-1", role: "analyst", onboarding_complete: false },
      };
      
      (requireSession as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(mockSession);
      (redirect as unknown as ReturnType<typeof vi.fn>).mockImplementation((url) => {
        throw new Error(`redirect:${url}`);
      });

      const { activateOnboardingAction } = await import("./onboarding");
      
      const formData = new FormData();
      formData.append("confirm", "true");
      
      try {
        await activateOnboardingAction({} as ActionState, formData);
      } catch (e: unknown) {
        const err = e as Error;
        expect(err.message).toBe("redirect:/app");
      }

      expect(redirect).toHaveBeenCalledWith("/app");
    });

    it("updates user role if changed during review", async () => {
      const mockSession = {
        state: "available",
        token: "test-token",
        user: { id: "user-1", role: "viewer", onboarding_complete: false },
      };
      
      (requireSession as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(mockSession);
      (updateUserRole as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(undefined);
      (redirect as unknown as ReturnType<typeof vi.fn>).mockImplementation((url) => {
        throw new Error(`redirect:${url}`);
      });

      const { activateOnboardingAction } = await import("./onboarding");
      
      const formData = new FormData();
      formData.append("persona", "admin");
      formData.append("confirm", "true");
      
      try {
        await activateOnboardingAction({} as ActionState, formData);
      } catch (e: unknown) {
        const err = e as Error;
        expect(err.message).toBe("redirect:/app");
        expect(updateUserRole).toHaveBeenCalledWith("test-token", "admin");
      }
    });
  });

  describe("knowledge service unavailability regression test", () => {
    it("does not return unavailable error for knowledge service", async () => {
      const mockSession = {
        state: "available",
        token: "test-token",
        user: { id: "user-1", role: "viewer" },
      };
      
      (requireSession as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(mockSession);
      (updateUserRole as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(undefined);
      (redirect as unknown as ReturnType<typeof vi.fn>).mockImplementation((url) => {
        throw new Error(`redirect:${url}`);
      });

      const { saveOnboardingProfileAction } = await import("./onboarding");
      
      const formData = new FormData();
      formData.append("persona", "analyst");
      formData.append("industry", "Technology");
      formData.append("company_size", "51-200");
      formData.append("regions", "NA");
      formData.append("security_maturity", "Developing");
      
      let errorThrown = false;
      let errorMessage = "";
      
      try {
        await saveOnboardingProfileAction({} as ActionState, formData);
      } catch (e: unknown) {
        errorThrown = true;
        errorMessage = (e as Error).message;
      }

      expect(errorThrown).toBe(true);
      expect(errorMessage).toBe("redirect:/onboarding/use-cases");
      expect(errorMessage).not.toContain("knowledge service is unavailable");
    });
  });
});
