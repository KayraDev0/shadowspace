import { useState } from "react";

/** The optional columns of the subdomain table, in table order. */
export const COLUMN_IDS = [
  "status",
  "confidence",
  "http",
  "title",
  "tls",
  "technologies",
  "probe",
  "addresses",
  "cname",
  "sources",
  "findings",
] as const;
export type ColumnId = (typeof COLUMN_IDS)[number];

/** Chosen so that the default table fits a 1280px screen without scrolling sideways. */
export const DEFAULT_COLUMNS: readonly ColumnId[] = [
  "status",
  "http",
  "title",
  "tls",
  "technologies",
  "findings",
];

/** Minimum width in rem, and the share of any room left over. */
const TRACKS: Record<ColumnId, [number, number?]> = {
  status: [6.5],
  confidence: [5.5],
  http: [4],
  title: [8, 1.5],
  tls: [7.5],
  technologies: [8, 1.5],
  probe: [8.5],
  addresses: [9.5, 1.3],
  cname: [9, 1.5],
  sources: [9, 1.4],
  findings: [6, 0.8],
};
const NAME: [number, number] = [11, 2];
const REASON_REM = 7.5;
/** `gap-3` between tracks and the row's `px-4`. */
const GAP_REM = 0.75;
const PADDING_REM = 2;

const track = ([min, grow]: [number, number?]) =>
  grow ? `minmax(${min}rem,${grow}fr)` : `${min}rem`;

export function tableLayout(visible: readonly ColumnId[], withReason: boolean) {
  const tracks = [
    track(NAME),
    ...(withReason ? [`${REASON_REM}rem`] : []),
    ...visible.map((id) => track(TRACKS[id])),
  ];
  const widths =
    NAME[0] + (withReason ? REASON_REM : 0) + visible.reduce((sum, id) => sum + TRACKS[id][0], 0);
  return {
    template: tracks.join(" "),
    minWidth: `${widths + (tracks.length - 1) * GAP_REM + PADDING_REM}rem`,
  };
}

const STORAGE_KEY = "shadowspace.subdomainColumns";

function stored(): readonly ColumnId[] {
  try {
    const raw: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "null");
    return Array.isArray(raw) ? COLUMN_IDS.filter((id) => raw.includes(id)) : DEFAULT_COLUMNS;
  } catch {
    return DEFAULT_COLUMNS;
  }
}

export function useColumns() {
  const [visible, setVisible] = useState(stored);
  const save = (next: readonly ColumnId[]) => {
    setVisible(next);
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      // Remembering the choice is only a convenience.
    }
  };
  return {
    visible,
    toggle: (id: ColumnId) =>
      save(COLUMN_IDS.filter((item) => (item === id) !== visible.includes(item))),
    reset: () => save(DEFAULT_COLUMNS),
  };
}
