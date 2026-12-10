"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { signOutAction } from "@/actions/auth";
import type { CurrentUser } from "@/lib/api/schemas";
import { isRole, ROLE_LABELS } from "@/lib/roles";

type HeaderProps = {
  user: CurrentUser | null;
};

type NavItem = { href: string; label: string };

/** Navigation roles are allowed to see. Viewers get the read-only subset. */
const VIEWER_NAV: readonly NavItem[] = [
  { href: "/app/findings", label: "Findings" },
  { href: "/app/profile", label: "Profile" },
];

const FULL_NAV: readonly NavItem[] = [
  { href: "/app/exercises", label: "Exercises" },
  { href: "/app/findings", label: "Findings" },
  { href: "/app/intelligence", label: "Intelligence" },
  { href: "/app/profile", label: "Profile" },
];

export function AppHeader({ user }: HeaderProps) {
  const pathname = usePathname();
  const isViewer = user?.role === "viewer";
  const nav = isViewer ? VIEWER_NAV : FULL_NAV;
  const roleLabel = user && isRole(user.role) ? ROLE_LABELS[user.role] : user?.role;

  return (
    <header className="app-header">
      <div className="app-header__inner page-width">
        <div className="wordmark">
          <Link href="/app">VORSYGHTA</Link>
        </div>
        <nav aria-label="Workspace">
          {nav.map((item) => (
            <Link
              key={item.href}
              href={item.href}
              className={pathname === item.href ? "is-active" : undefined}
              aria-current={pathname === item.href ? "page" : undefined}
            >
              {item.label}
            </Link>
          ))}
        </nav>
        {user ? (
          <div className="app-header__user">
            <div className="user-identity">
              <span className="user-name">{user.user_id}</span>
              <span className={`role-badge role-badge--${user.role}`} title={roleLabel}>
                {roleLabel}
              </span>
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