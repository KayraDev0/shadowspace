import { lazy, Suspense, type ComponentType } from "react";
import { createBrowserRouter, type RouteObject } from "react-router-dom";

import { AppLayout } from "@/app/layout/AppLayout";
import { NotFound, RouteError } from "@/app/RouteError";

const page = (load: () => Promise<{ default: ComponentType }>) => {
  const Component = lazy(load);
  return <Component />;
};

const ReportPage = lazy(() => import("@/features/report/ReportPage"));

const investigationRoutes: RouteObject[] = [
  { index: true, element: page(() => import("@/features/investigations/OverviewTab")) },
  { path: "domain", element: page(() => import("@/features/domain/DomainTab")) },
  { path: "dns", element: page(() => import("@/features/dns/DnsTab")) },
  {
    path: "subdomains",
    element: page(() => import("@/features/subdomains/SubdomainsTab")),
  },
  { path: "ssl", element: page(() => import("@/features/ssl/SslTab")) },
  { path: "web", element: page(() => import("@/features/web/WebTab")) },
  {
    path: "technologies",
    element: page(() => import("@/features/technologies/TechnologiesTab")),
  },
  { path: "exposure", element: page(() => import("@/features/exposure/ExposureTab")) },
  { path: "email", element: page(() => import("@/features/email/EmailTab")) },
  { path: "findings", element: page(() => import("@/features/findings/FindingsTab")) },
  { path: "changes", element: page(() => import("@/features/changes/ChangesTab")) },
  { path: "graph", element: page(() => import("@/features/graph/GraphTab")) },
];

export const router = createBrowserRouter([
  // The report is a page of its own: no sidebar or top bar, so it prints as a document.
  {
    path: "/investigations/:id/report",
    errorElement: <RouteError />,
    element: (
      <Suspense fallback={null}>
        <ReportPage />
      </Suspense>
    ),
  },
  {
    element: <AppLayout />,
    errorElement: <RouteError />,
    children: [
      { path: "/", element: page(() => import("@/features/dashboard/DashboardPage")) },
      { path: "/new", element: page(() => import("@/features/investigations/NewPage")) },
      {
        path: "/investigations",
        element: page(() => import("@/features/investigations/ListPage")),
      },
      {
        path: "/investigations/:id",
        element: page(() => import("@/features/investigations/InvestigationLayout")),
        children: investigationRoutes,
      },
      { path: "/reports", element: page(() => import("@/features/report/ReportsPage")) },
      { path: "/settings", element: page(() => import("@/features/settings/SettingsPage")) },
      {
        path: "/settings/domains",
        element: page(() => import("@/features/verification/VerificationsPage")),
      },
      { path: "*", element: <NotFound /> },
    ],
  },
]);
