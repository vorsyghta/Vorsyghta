"use server";

import { redirect } from "next/navigation";
import { z } from "zod";

import { updateUserRole } from "@/lib/api/client";
import type { ActionState } from "@/lib/action-state";
import { requireSession } from "@/lib/session";

const roleSchema = z.enum(["admin", "analyst", "viewer", "pilot_sponsor"]);

/** Persist a role change for the signed-in user. */
export async function updateProfileAction(
  _previousState: ActionState,
  formData: FormData,
): Promise<ActionState> {
  const session = await requireSession("/app/profile");
  if (session.state === "unavailable") {
    return { status: "error", message: "Identity service unavailable. Sign in again." };
  }

  const role = roleSchema.safeParse(formData.get("role"));
  if (!role.success) {
    return { status: "error", message: "Select a valid role." };
  }

  const result = await updateUserRole(session.token, role.data);
  if (!result.ok) {
    return { status: "error", message: "Could not update role. Try again." };
  }

  redirect("/app/profile");
}
