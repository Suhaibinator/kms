import { Search } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/router";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import CommandPalette from "@/components/palette/CommandPalette";
import ShortcutsDialog from "@/components/ShortcutsDialog";
import { Button } from "@/components/ui/button";
import { Kbd } from "@/components/ui/kbd";
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { TooltipProvider } from "@/components/ui/tooltip";
import { WorkspaceSwitcher } from "@/components/WorkspaceSwitcher";
import { useAuth } from "@/context/AuthContext";
import { displayNamespace } from "@/lib/format";
import { links, type WorkspaceRef } from "@/lib/links";
import { useNavigationNamespace } from "@/lib/navigation-namespace";
import { isApplePlatform, isShortcutSheetKey } from "@/lib/shortcuts";
import type { Identity } from "@/lib/types";
import { Icon } from "./icons";
import { LogoMark } from "./LogoMark";
import { ThemeSwitch } from "./ThemeSwitch";

interface NavItem {
  href: string;
  label: string;
  icon: ReactNode;
  exact?: boolean;
  adminOnly?: boolean;
  /**
   * Deep link into the page with the operator's current workspace (an
   * application, and its environment once chosen), so the selection does not
   * reset on every lateral move. `href` stays bare for active matching.
   */
  withNamespace?: (ws: WorkspaceRef) => string;
}

interface NavGroup {
  label?: string;
  items: NavItem[];
}

// Applications is the primary destination, so it stands alone above the
// per-resource "Browse" pages that are entered from an application page.
export const NAV: NavGroup[] = [
  {
    items: [{ href: "/", label: "Overview", icon: <Icon.dashboard />, exact: true }],
  },
  {
    items: [
      {
        href: "/applications",
        label: "Applications",
        icon: <Icon.application />,
        adminOnly: true,
        withNamespace: (ws) => links.application(ws.app, { env: ws.env }),
      },
    ],
  },
  {
    label: "Browse",
    items: [
      { href: "/namespaces", label: "App environments", icon: <Icon.namespace /> },
      {
        href: "/parameters",
        label: "Parameters",
        icon: <Icon.parameter />,
        withNamespace: (ws) => links.parameters(ws),
      },
      {
        href: "/secrets",
        label: "Secrets",
        icon: <Icon.secret />,
        withNamespace: (ws) => links.secrets(ws),
      },
      {
        href: "/releases",
        label: "Releases",
        icon: <Icon.release />,
        withNamespace: (ws) => links.releases({ app: ws.app, env: ws.env }),
      },
    ],
  },
  {
    label: "Access control",
    items: [
      { href: "/policies", label: "Policies", icon: <Icon.policy />, adminOnly: true },
      { href: "/identities", label: "Identities", icon: <Icon.identity />, adminOnly: true },
    ],
  },
  {
    label: "Operations",
    items: [
      { href: "/audit", label: "Audit log", icon: <Icon.audit /> },
      { href: "/posture", label: "Security posture", icon: <Icon.posture />, adminOnly: true },
      { href: "/subscribers", label: "Subscribers", icon: <Icon.subscribers />, adminOnly: true },
      { href: "/health", label: "Health & keys", icon: <Icon.health />, adminOnly: true },
    ],
  },
];

function isActive(pathname: string, item: NavItem): boolean {
  if (item.exact) return pathname === item.href;
  return pathname === item.href || pathname.startsWith(`${item.href}/`);
}

const MAC_SHORTCUT_LABEL = "⌘K";
const OTHER_SHORTCUT_LABEL = "Ctrl K";

// Lives in lib/shortcuts.ts alongside the rest of the keyboard model; re-exported
// here because the shell is where callers have always looked for it.
export { isApplePlatform };

/**
 * The visible shortcut chip. The server has no platform to ask, so it renders
 * the Mac label and the client corrects it after hydration — swapping in an
 * effect rather than during render keeps the two markups identical.
 */
function useShortcutLabel(): string {
  const [label, setLabel] = useState(MAC_SHORTCUT_LABEL);
  useEffect(() => {
    if (!isApplePlatform()) setLabel(OTHER_SHORTCUT_LABEL);
  }, []);
  return label;
}

function SidebarContent({
  groups,
  pathname,
  identity,
  logout,
  onNavigate,
  onSearch,
  shortcutLabel,
  namespace,
}: {
  groups: NavGroup[];
  pathname: string;
  identity: { name: string; kind: string } | null;
  logout: () => void;
  onNavigate?: () => void;
  onSearch: () => void;
  shortcutLabel: string;
  namespace: WorkspaceRef | null;
}) {
  const router = useRouter();
  return (
    <>
      <Link href="/" className="sidebar-brand" onClick={onNavigate}>
        <LogoMark />
        <div>
          <div className="brand-name">KMS</div>
          <div className="brand-sub">Parameter &amp; Secret Store</div>
        </div>
      </Link>

      {identity?.kind === "admin" ? (
        <WorkspaceSwitcher
          current={namespace}
          onSwitch={(next) => {
            // Keep the resource section, dropping keys, filters and actions from the old scope.
            const section = groups
              .flatMap((group) => group.items)
              .find((item) => isActive(pathname, item));
            const href =
              pathname === "/applications/environment"
                ? links.environment(next.app, next.env)
                : (section?.withNamespace?.(next) ??
                  links.application(next.app, { env: next.env }));
            void router.push(href);
          }}
        />
      ) : null}

      <button
        type="button"
        className="nav-search"
        onClick={onSearch}
        aria-keyshortcuts="Meta+K Control+K"
      >
        {/* The nav rows' own icon box, so the glyph and the label beside it land
            on the same two edges as every row beneath them; a bare 15px svg was
            a 15px flex item and put both 1px out. */}
        <span className="nav-icon">
          <Search size={16} strokeWidth={1.9} aria-hidden />
        </span>
        <span className="nav-search-label">Search…</span>
        <Kbd>{shortcutLabel}</Kbd>
      </button>

      <nav className="nav" aria-label="Primary navigation">
        {groups.map((group) => (
          <div key={group.label ?? group.items[0]?.href}>
            {group.label ? <div className="nav-section-label">{group.label}</div> : null}
            {group.items.map((item) => (
              <Link
                key={item.href}
                href={namespace && item.withNamespace ? item.withNamespace(namespace) : item.href}
                className={`nav-link ${isActive(pathname, item) ? "active" : ""}`}
                aria-current={isActive(pathname, item) ? "page" : undefined}
                onClick={onNavigate}
              >
                <span className="nav-icon">{item.icon}</span>
                {item.label}
              </Link>
            ))}
          </div>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className="sidebar-theme">
          <span>Appearance</span>
          <ThemeSwitch />
        </div>
        <div className="identity-card">
          <div className="who">{identity?.name ?? "Unknown"}</div>
          <div className="kind">{identity?.kind ?? "session"}</div>
        </div>
        <Button type="button" variant="ghost" className="w-full" onClick={logout}>
          <Icon.logout />
          Log out
        </Button>
      </div>
    </>
  );
}

/** The strip a client identity sees: what it is bound to, and why admin pages are missing. */
function IdentityStrip({ identity }: { identity: Identity }) {
  const method = identity.auth_method ? ` (${identity.auth_method})` : "";
  const binding = identity.namespace
    ? ` bound to ${displayNamespace(identity.namespace)}`
    : ", not bound to an environment";
  return (
    <div className="identity-strip" role="note">
      Signed in as client identity <span className="mono">{identity.name}</span>
      {method}
      {binding}. Application management requires an admin identity.
    </div>
  );
}

export function isPaletteShortcut(event: KeyboardEvent): boolean {
  return (event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === "k";
}

/**
 * Base UI leaves a closing popup in the portal briefly for its exit animation.
 * Only an open dialog owns focus and may veto the palette shortcut; treating
 * every mounted popup as active would leave the shortcut disabled after a
 * modal has already finished closing.
 */
function anotherDialogOwnsInteraction(): boolean {
  return Boolean(document.querySelector('[data-slot="dialog-content"][data-open]'));
}

export default function AppShell({ children }: { children: ReactNode }) {
  const router = useRouter();
  const { identity, logout } = useAuth();
  const [navOpen, setNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const shortcutLabel = useShortcutLabel();
  const namespace = useNavigationNamespace();
  const visibleNav = useMemo(
    () =>
      NAV.map((group) => ({
        ...group,
        items: group.items.filter((item) => !item.adminOnly || identity?.kind === "admin"),
      })).filter((group) => group.items.length > 0),
    [identity?.kind],
  );

  // Close the drawer whenever the route changes (including query-only
  // navigation between detail pages).
  useEffect(() => {
    const close = () => setNavOpen(false);
    router.events.on("routeChangeStart", close);
    return () => router.events.off("routeChangeStart", close);
  }, [router.events]);

  // A drawer must release its portal and focus lock when desktop navigation returns.
  useEffect(() => {
    const desktop = window.matchMedia("(min-width: 769px)");
    const closeOnDesktop = () => {
      if (desktop.matches) setNavOpen(false);
    };
    closeOnDesktop();
    desktop.addEventListener("change", closeOnDesktop);
    return () => desktop.removeEventListener("change", closeOnDesktop);
  }, []);

  // The shell owns the global shortcuts: ⌘K / Ctrl+K toggles the palette, and
  // `?` outside a text field opens the sheet that documents both. Registered
  // once here rather than per page, so every route answers to them identically.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (isPaletteShortcut(event)) {
        event.preventDefault();
        // Ctrl/Cmd+K still closes the palette itself. Opening a second dialog
        // over an editor would bypass that editor's dirty-discard guard, so an
        // already-open modal gets the shortcut instead.
        setPaletteOpen((open) => {
          if (open) return false;
          return !anotherDialogOwnsInteraction();
        });
        return;
      }
      if (isShortcutSheetKey(event)) {
        event.preventDefault();
        setPaletteOpen(false);
        setShortcutsOpen(true);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const openPalette = () => {
    if (!anotherDialogOwnsInteraction()) setPaletteOpen(true);
  };

  return (
    <TooltipProvider delay={300}>
      <div className="app-shell">
        {/* First focus stop on every page, so keyboard users can jump the nav. */}
        <a
          href="#main-content"
          className="sr-only rounded-md focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-100 focus:bg-popover focus:px-3 focus:py-2 focus:text-sm focus:ring-1 focus:ring-border"
        >
          Skip to content
        </a>
        <Sheet open={navOpen} onOpenChange={setNavOpen}>
          <header className="mobile-topbar">
            <SheetTrigger
              render={
                <Button
                  type="button"
                  variant="outline"
                  size="icon"
                  // No hand-coded 44px any more: the mobile touch floor is keyed
                  // on [data-size], which a Base UI `render` trigger keeps even
                  // though it replaces data-slot="button" with its own slot.
                  className="hidden shrink-0 max-md:inline-flex"
                  aria-label="Open navigation"
                />
              }
            >
              <Icon.menu />
            </SheetTrigger>
            <Link href="/" className="mobile-topbar-brand">
              <LogoMark />
              <span>KMS</span>
            </Link>
          </header>
          <SheetContent
            side="left"
            closeLabel="Close navigation"
            // The width utilities carry SheetContent's own `data-[side=left]:`
            // prefix: twMerge only merges classes with the same prefix, and the
            // attribute selector also outranks a bare utility, so the plain
            // `w-[…] max-w-none` pair was dead and the drawer rendered at the
            // component's 75% / max-w-sm instead of 300px.
            className="mobile-sidebar gap-0 p-0 data-[side=left]:w-[min(84vw,300px)] data-[side=left]:sm:max-w-none"
          >
            <SheetTitle className="sr-only">Primary navigation</SheetTitle>
            <SidebarContent
              groups={visibleNav}
              pathname={router.pathname}
              identity={identity}
              logout={logout}
              onNavigate={() => setNavOpen(false)}
              onSearch={() => {
                setNavOpen(false);
                openPalette();
              }}
              shortcutLabel={shortcutLabel}
              namespace={namespace}
            />
          </SheetContent>
        </Sheet>

        <aside className="sidebar desktop-sidebar">
          <SidebarContent
            groups={visibleNav}
            pathname={router.pathname}
            identity={identity}
            logout={logout}
            onSearch={openPalette}
            shortcutLabel={shortcutLabel}
            namespace={namespace}
          />
        </aside>

        {/* tabIndex lets the skip link land focus here in every browser, not just
            move the scroll. */}
        <main id="main-content" className="main" tabIndex={-1}>
          {identity && identity.kind !== "admin" ? <IdentityStrip identity={identity} /> : null}
          <div className="page">{children}</div>
        </main>
        <CommandPalette
          open={paletteOpen}
          onOpenChange={setPaletteOpen}
          onShortcuts={() => setShortcutsOpen(true)}
        />
        <ShortcutsDialog open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
      </div>
    </TooltipProvider>
  );
}
