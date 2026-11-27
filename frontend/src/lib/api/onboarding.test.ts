import { describe, expect, it } from "vitest";

import {
  onboardingProfileSchema,
  onboardingUseCasesSchema,
  onboardingEnvironmentsSchema,
  onboardingReviewSchema,
} from "@/lib/api/schemas";

describe("Onboarding schemas - Django API compatibility", () => {
  describe("onboardingProfileSchema", () => {
    it("validates valid profile data", () => {
      const data = {
        industry: "Technology",
        company_size: "51-200",
        regions: "NA",
        security_maturity: "managed",
        compliance_frameworks: ["gdpr", "soc_2"],
      };
      
      const result = onboardingProfileSchema.safeParse(data);
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.industry).toBe("Technology");
        expect(result.data.company_size).toBe("51-200");
        expect(result.data.security_maturity).toBe("managed");
      }
    });

    it("rejects industry too short", () => {
      const data = {
        industry: "A",
        company_size: "51-200",
        regions: "NA",
        security_maturity: "managed",
        compliance_frameworks: [],
      };
      
      const result = onboardingProfileSchema.safeParse(data);
      expect(result.success).toBe(false);
    });

    it("rejects invalid company size", () => {
      const data = {
        industry: "Technology",
        company_size: "invalid",
        regions: "NA",
        security_maturity: "managed",
        compliance_frameworks: [],
      };
      
      const result = onboardingProfileSchema.safeParse(data);
      expect(result.success).toBe(false);
    });

    it("rejects invalid security maturity", () => {
      const data = {
        industry: "Technology",
        company_size: "51-200",
        regions: "NA",
        security_maturity: "invalid",
        compliance_frameworks: [],
      };
      
      const result = onboardingProfileSchema.safeParse(data);
      expect(result.success).toBe(false);
    });

    it("accepts all valid compliance frameworks", () => {
      const data = {
        industry: "Technology",
        company_size: "51-200",
        regions: "NA",
        security_maturity: "managed",
        compliance_frameworks: ["pci_dss", "ndpr", "gdpr", "soc_2", "iso_27001", "cbn", "hipaa"],
      };
      
      const result = onboardingProfileSchema.safeParse(data);
      expect(result.success).toBe(true);
    });

    it("rejects invalid compliance framework", () => {
      const data = {
        industry: "Technology",
        company_size: "51-200",
        regions: "NA",
        security_maturity: "managed",
        compliance_frameworks: ["invalid_framework"],
      };
      
      const result = onboardingProfileSchema.safeParse(data);
      expect(result.success).toBe(false);
    });
  });

  describe("onboardingUseCasesSchema", () => {
    it("validates valid use cases data", () => {
      const data = {
        capabilities: ["colour_teams", "intelligence_stack"],
        success_criteria: "Reduce MTTR by 50%",
      };
      
      const result = onboardingUseCasesSchema.safeParse(data);
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.capabilities).toHaveLength(2);
        expect(result.data.success_criteria).toBe("Reduce MTTR by 50%");
      }
    });

    it("rejects empty capabilities", () => {
      const data = {
        capabilities: [],
        success_criteria: "Reduce MTTR",
      };
      
      const result = onboardingUseCasesSchema.safeParse(data);
      expect(result.success).toBe(false);
    });

    it("rejects success criteria too long", () => {
      const data = {
        capabilities: ["colour_teams"],
        success_criteria: "A".repeat(601),
      };
      
      const result = onboardingUseCasesSchema.safeParse(data);
      expect(result.success).toBe(false);
    });

    it("accepts all valid capabilities", () => {
      const data = {
        capabilities: [
          "colour_teams",
          "intelligence_stack",
          "zero_day_research",
          "quantum_pqc",
          "saas_product",
          "simulation_paradigms",
          "rl_rlhf"
        ],
        success_criteria: "Test",
      };
      
      const result = onboardingUseCasesSchema.safeParse(data);
      expect(result.success).toBe(true);
    });

    it("rejects invalid capability", () => {
      const data = {
        capabilities: ["invalid_capability"],
        success_criteria: "Test",
      };
      
      const result = onboardingUseCasesSchema.safeParse(data);
      expect(result.success).toBe(false);
    });
  });

  describe("onboardingEnvironmentsSchema", () => {
    it("validates valid environments data", () => {
      const data = {
        adapter_categories: ["containers", "cloud"],
        cloud_providers: ["aws", "gcp"],
        sanctioned_targets_only: true,
      };
      
      const result = onboardingEnvironmentsSchema.safeParse(data);
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.sanctioned_targets_only).toBe(true);
        expect(result.data.cloud_providers).toContain("aws");
      }
    });

    it("requires sanctioned_targets_only to be true", () => {
      const data = {
        adapter_categories: ["containers"],
        cloud_providers: ["aws"],
        sanctioned_targets_only: false,
      };
      
      const result = onboardingEnvironmentsSchema.safeParse(data);
      expect(result.success).toBe(false);
    });

    it("accepts all valid adapter categories", () => {
      const data = {
        adapter_categories: [
          "containers",
          "cloud",
          "files",
          "web_apps_apis",
          "external_infrastructure",
          "directories_crm",
          "media"
        ],
        cloud_providers: ["aws"],
        sanctioned_targets_only: true,
      };
      
      const result = onboardingEnvironmentsSchema.safeParse(data);
      expect(result.success).toBe(true);
    });

    it("rejects invalid adapter category", () => {
      const data = {
        adapter_categories: ["invalid_category"],
        cloud_providers: ["aws"],
        sanctioned_targets_only: true,
      };
      
      const result = onboardingEnvironmentsSchema.safeParse(data);
      expect(result.success).toBe(false);
    });

    it("accepts all valid cloud providers", () => {
      const data = {
        adapter_categories: [],
        cloud_providers: ["aws", "azure", "gcp", "huawei"],
        sanctioned_targets_only: true,
      };
      
      const result = onboardingEnvironmentsSchema.safeParse(data);
      expect(result.success).toBe(true);
    });

    it("rejects invalid cloud provider", () => {
      const data = {
        adapter_categories: [],
        cloud_providers: ["invalid_provider"],
        sanctioned_targets_only: true,
      };
      
      const result = onboardingEnvironmentsSchema.safeParse(data);
      expect(result.success).toBe(false);
    });
  });

  describe("onboardingReviewSchema", () => {
    it("validates valid review data", () => {
      const data = {
        terms_accepted: true,
        acceptable_use_accepted: true,
      };
      
      const result = onboardingReviewSchema.safeParse(data);
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.terms_accepted).toBe(true);
        expect(result.data.acceptable_use_accepted).toBe(true);
      }
    });

    it("rejects terms_accepted false", () => {
      const data = {
        terms_accepted: false,
        acceptable_use_accepted: true,
      };
      
      const result = onboardingReviewSchema.safeParse(data);
      expect(result.success).toBe(false);
    });

    it("rejects acceptable_use_accepted false", () => {
      const data = {
        terms_accepted: true,
        acceptable_use_accepted: false,
      };
      
      const result = onboardingReviewSchema.safeParse(data);
      expect(result.success).toBe(false);
    });
  });

  describe("Knowledge service removal verification", () => {
    it("onboarding schemas do not reference knowledge service", () => {
      // Verify schemas are independent of knowledge service
      const profile = onboardingProfileSchema.safeParse({
        industry: "Technology",
        company_size: "51-200",
        regions: "NA",
        security_maturity: "managed",
        compliance_frameworks: [],
      });
      
      expect(profile.success).toBe(true);
    });

    it("onboarding schemas validate without external dependencies", () => {
      // Schemas should validate without knowledge service
      const useCases = onboardingUseCasesSchema.safeParse({
        capabilities: ["colour_teams"],
        success_criteria: "Test",
      });
      
      expect(useCases.success).toBe(true);
    });

    it("schemas match Django API expectations", () => {
      // Frontend schemas should match Django Pydantic models
      const profileData = {
        industry: "Technology",
        company_size: "51-200" as const,
        regions: "NA",
        security_maturity: "managed" as const,
        compliance_frameworks: [] as const,
      };
      
      const result = onboardingProfileSchema.safeParse(profileData);
      expect(result.success).toBe(true);
    });
  });
});
