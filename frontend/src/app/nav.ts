import {
  Cpu,
  FileText,
  Gauge,
  GitCompareArrows,
  Globe,
  LayoutDashboard,
  List,
  Lock,
  Mail,
  Network,
  Plus,
  Server,
  Settings,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Waypoints,
  type LucideIcon,
} from "lucide-react";

import type { Translation } from "@/i18n/tr";

export interface NavItem {
  key: keyof Translation["nav"];
  path: string;
  icon: LucideIcon;
  soon?: boolean;
}

export const MAIN_NAV: NavItem[] = [
  { key: "dashboard", path: "/", icon: LayoutDashboard },
  { key: "newInvestigation", path: "/new", icon: Plus },
  { key: "investigations", path: "/investigations", icon: List },
  { key: "reports", path: "/reports", icon: FileText },
  { key: "settings", path: "/settings", icon: Settings },
];

/** Paths are relative to `/investigations/:id`. */
export const INVESTIGATION_NAV: NavItem[] = [
  { key: "overview", path: "", icon: Gauge },
  { key: "domain", path: "domain", icon: Globe },
  { key: "dns", path: "dns", icon: Network },
  { key: "subdomains", path: "subdomains", icon: Waypoints },
  { key: "ssl", path: "ssl", icon: Lock },
  { key: "web", path: "web", icon: ShieldCheck },
  { key: "technologies", path: "technologies", icon: Cpu },
  { key: "exposure", path: "exposure", icon: Server },
  { key: "email", path: "email", icon: Mail },
  { key: "findings", path: "findings", icon: ShieldAlert },
  { key: "changes", path: "changes", icon: GitCompareArrows },
  { key: "graph", path: "graph", icon: Share2 },
];

export function investigationPath(id: string, section = ""): string {
  return section ? `/investigations/${id}/${section}` : `/investigations/${id}`;
}

export function currentInvestigationId(pathname: string): string | undefined {
  return /^\/investigations\/([^/]+)/.exec(pathname)?.[1];
}

export function reportPath(id: string): string {
  return `/investigations/${id}/report`;
}

export const VERIFICATIONS_PATH = "/settings/domains";

export function verificationsPath(domain?: string): string {
  return domain ? `${VERIFICATIONS_PATH}?${new URLSearchParams({ domain })}` : VERIFICATIONS_PATH;
}

/** The new scan page, optionally with the domain and tier filled in. */
export function newScanPath(domain: string, tier?: 2): string {
  const query = new URLSearchParams({ domain });
  if (tier) query.set("tier", String(tier));
  return `/new?${query}`;
}
