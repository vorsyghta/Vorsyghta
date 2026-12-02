"use client";

import { useActionState } from "react";

import type { ActionState } from "@/lib/action-state";
import { initialActionState } from "@/lib/action-state";
import { SubmitButton } from "@/components/submit-button";

type ProfileCardProps = {
  action: (state: ActionState, formData: FormData) => Promise<ActionState>;
  user: {
    user_id: string;
    tenant_id: string;
    role: string;
    is_verified?: boolean | null | undefined;
    email?: string | null | undefined;
    tenant?: { name: string } | null | undefined;
    onboarding_complete?: boolean | null | undefined;
  };
};

const ROLES: ReadonlyArray<{ value: string; label: string }> = [
  { value: "admin", label: "System Administrator" },
  { value: "analyst", label: "Security Analyst" },
  { value: "pilot_sponsor", label: "Pilot Sponsor / Approver" },
  { value: "viewer", label: "Viewer / Stakeholder" },
];

export function ProfileCard({ action, user }: ProfileCardProps) {
  const [state, formAction] = useActionState(action, initialActionState);
  const currentRole = ROLES.find((r) => r.value === user.role) ?? {
    value: user.role,
    label: user.role,
  };

  return (
    <section className="profile-card" aria-labelledby="profile-heading">
      <h2 id="profile-heading">Profile</h2>

      {state.status === "error" ? (
        <p className="form-message form-message--error" role="alert">{state.message}</p>
      ) : null}

      <dl className="profile-details">
        <div>
          <dt>Name</dt>
          <dd>{user.user_id}</dd>
        </div>
        <div>
          <dt>Tenant</dt>
          <dd>{user.tenant?.name ?? user.tenant_id}</dd>
        </div>
        <div>
          <dt>Email</dt>
          <dd>{user.email ?? "Not reported"}</dd>
        </div>
        <div>
          <dt>Email verified</dt>
          <dd>{user.is_verified ? "Yes" : "No"}</dd>
        </div>
        <div>
          <dt>Onboarding complete</dt>
          <dd>{user.onboarding_complete ? "Yes" : "No"}</dd>
        </div>
        <div>
          <dt>Role</dt>
          <dd>{currentRole.label}</dd>
        </div>
      </dl>

      <form action={formAction} className="profile-role-form">
        <fieldset>
          <legend>Update role</legend>
          {ROLES.map((role) => (
            <label className="profile-choice" key={role.value}>
              <input
                type="radio"
                name="role"
                value={role.value}
                defaultChecked={role.value === user.role}
              />
              <span>{role.label}</span>
            </label>
          ))}
        </fieldset>
        <div className="profile-actions">
          <SubmitButton pendingLabel="Saving role...">Save role</SubmitButton>
        </div>
      </form>
    </section>
  );
}
