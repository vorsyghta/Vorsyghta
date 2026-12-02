import type { Metadata } from "next";
import { redirect } from "next/navigation";

import { ProfileCard } from "@/components/profile";
import { updateProfileAction } from "@/actions/profile";
import { signOutAction } from "@/actions/auth";
import { fetchCurrentUser } from "@/lib/api/client";
import { requireSession } from "@/lib/session";

export const metadata: Metadata = {
  title: "Profile settings",
  description: "Review your identity, role, and account settings.",
  robots: { index: false, follow: false },
};

export const dynamic = "force-dynamic";

function NotificationsSettings() {
  return (
    <section className="data-panel" aria-labelledby="notifications-heading">
      <div className="data-panel__heading">
        <h2 id="notifications-heading">Notifications</h2>
      </div>
      <p className="form-message form-message--info">
        Notification preferences are not yet backed by a persisted settings store. Email and in-app
        notification controls will appear here once the preference service is enabled.
      </p>
    </section>
  );
}

export default async function ProfilePage() {
  const session = await requireSession("/app/profile");
  if (session.state === "unavailable") {
    return (
      <main className="centered-state centered-state--app" id="main-content">
        <p className="eyebrow">Profile unavailable</p>
        <h1>Identity cannot be verified.</h1>
        <p>Sign in again to manage your profile.</p>
        <div className="button-row">
          <a className="button button--primary" href="/sign-in?next=%2Fapp%2Fprofile">
            Sign in
          </a>
        </div>
      </main>
    );
  }

  const user = await fetchCurrentUser(session.token);
  if (!user.ok) {
    redirect("/sign-in?next=%2Fapp%2Fprofile");
  }

  return (
    <main className="app-main" id="main-content">
      <div className="settings-heading">
        <p className="eyebrow">Account settings</p>
        <h1>Profile</h1>
        <p>
          Your identity and role determine what you can see and do in the workspace. Role changes
          take effect on your next session.
        </p>
      </div>

      <ProfileCard action={updateProfileAction} user={user.data} />

      <NotificationsSettings />

      <form action={signOutAction} className="sign-out-card">
        <section className="data-panel" aria-labelledby="signout-heading">
          <div className="data-panel__heading">
            <h2 id="signout-heading">Sign out</h2>
          </div>
          <p>
            Signing out clears your session cookie. You'll need to sign in again to access the
            workspace.
          </p>
          <div className="button-row">
            <button type="submit" className="button button--outline-dark">
              Sign out
            </button>
          </div>
        </section>
      </form>
    </main>
  );
}
