"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { signOutAction } from "@/actions/auth";
import type { CurrentUser } from "@/lib/api/schemas";

type HeaderProps = {
  user: CurrentUser | null;
};

export function AppHeader({ user }: HeaderProps) {
  const pathname = usePathname();

  return (
    <header className="app-header">
      <div className="app-header__inner page-width">
        <div className="wordmark">
          <Link href="/app">VORSYGHTA</Link>
        </div>
        <nav>
          <Link
            href="/app/exercises"
            className={pathname === "/app/exercises" ? "is-active" : undefined}
          >
            Exercises
          </Link>
          <Link
            href="/app/findings"
            className={pathname === "/app/findings" ? "is-active" : undefined}
          >
            Findings
          </Link>
          <Link
            href="/app/intelligence"
            className={pathname === "/app/intelligence" ? "is-active" : undefined}
          >
            Intelligence
          </Link>
          <Link
            href="/app/profile"
            className={pathname === "/app/profile" ? "is-active" : undefined}
          >
            Profile
          </Link>
        </nav>
        {user ? (
          <div className="app-header__user">
            <div className="user-identity">
              <span className="user-name">{user.user_id}</span>
              <span className={`role-badge role-badge--${user.role}`}>{user.role}</span>
            </div>
            <form action={signOutAction} className="sign-out-form">
              <button type="submit" className="button button--small button--outline-dark">
                Sign out
              </button>
            </form>
          </div>
        ) : null}
      </div>
    </header>
  );
}
