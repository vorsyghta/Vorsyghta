import type { ReactNode } from "react";

import { AppHeader } from "@/components/app-header";
import { getSessionState } from "@/lib/session";

export default async function AppLayout({ children }: { children: ReactNode }) {
  const session = await getSessionState();

  return (
    <div className="application-shell">
      <header className="app-header">
        <div className="app-header__inner page-width">
          <AppHeader user={session.state === "authenticated" ? session.user : null} />
        </div>
      </header>
      <main className="app-main">{children}</main>
    </div>
  );
}
