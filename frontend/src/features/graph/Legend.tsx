import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";

import type { NodeKind } from "@/lib/api/types";
import { SEVERITIES } from "@/lib/severity";

import type { LegendSpec, LegendSwatch } from "./exportPng";
import { CHANGE_HEX } from "./changes";
import { GRAPH_COLORS, KIND_SHAPE, SEVERITY_HEX, SHAPE_PATH, type GraphColors } from "./model";

/** One description for the on-screen legend and the PNG export. */
export function legendSpec(
  t: TFunction,
  kinds: readonly NodeKind[],
  changes = false,
  colors: GraphColors = GRAPH_COLORS,
): LegendSpec {
  const neutral = { fill: colors.neutralFill, stroke: colors.neutralBorder };
  const spec: LegendSpec = {
    title: t("graph.legend.title"),
    sections: [
      {
        heading: t("graph.legend.shapes"),
        items: kinds.map((kind): LegendSwatch => ({
          label: t(`graph.kind.${kind}`),
          shape: KIND_SHAPE[kind],
          ...neutral,
          style: kind === "external" ? "dashed" : "solid",
        })),
      },
      {
        heading: t("graph.legend.colors"),
        items: [
          ...SEVERITIES.map((severity): LegendSwatch => ({
            label: t(`severity.${severity}`),
            shape: "ellipse",
            fill: SEVERITY_HEX[severity],
            stroke: SEVERITY_HEX[severity],
          })),
          { label: t("graph.legend.none"), shape: "ellipse", ...neutral },
        ],
      },
      {
        heading: t("graph.legend.marks"),
        items: [
          {
            label: t("graph.legend.root"),
            shape: "round-rectangle",
            fill: colors.neutralFill,
            stroke: colors.primary,
          },
          {
            label: t("graph.legend.archive"),
            shape: "ellipse",
            fill: colors.surface,
            stroke: colors.neutralBorder,
            style: "dashed",
          },
          {
            label: t("graph.legend.takeover"),
            fill: "",
            stroke: SEVERITY_HEX.critical,
            style: "line",
          },
          { label: t("graph.legend.group"), shape: "barrel", ...neutral },
        ],
      },
    ],
  };
  if (changes) {
    spec.sections.push({
      heading: t("graph.legend.changes"),
      items: [
        {
          label: t("graph.legend.new"),
          shape: "ellipse",
          fill: neutral.fill,
          stroke: CHANGE_HEX.new,
        },
        {
          label: t("graph.legend.changed"),
          shape: "ellipse",
          fill: neutral.fill,
          stroke: CHANGE_HEX.changed,
        },
        {
          label: t("graph.legend.gone"),
          shape: "ellipse",
          fill: colors.background,
          stroke: CHANGE_HEX.gone,
          style: "dashed",
        },
        {
          label: t("graph.legend.groupChanges"),
          shape: "barrel",
          fill: neutral.fill,
          stroke: CHANGE_HEX.new,
        },
      ],
    });
  }
  return spec;
}

function Swatch({ item }: { item: LegendSwatch }) {
  if (item.style === "line") {
    return (
      <svg viewBox="0 0 24 24" className="size-3.5 shrink-0" aria-hidden>
        <path d="M1 12h22" stroke={item.stroke} strokeWidth={4} />
      </svg>
    );
  }
  return (
    <svg viewBox="-1 -1 26 26" className="size-3.5 shrink-0" aria-hidden>
      <path
        d={SHAPE_PATH[item.shape ?? "ellipse"]}
        fill={item.fill}
        fillOpacity={item.fill === item.stroke ? 0.35 : 1}
        stroke={item.stroke}
        strokeWidth={2.5}
        strokeDasharray={item.style === "dashed" ? "4 3" : undefined}
      />
    </svg>
  );
}

export function Legend({
  kinds,
  changes = false,
}: {
  kinds: readonly NodeKind[];
  changes?: boolean;
}) {
  const { t } = useTranslation();
  const spec = legendSpec(t, kinds, changes);
  return (
    <section aria-label={spec.title} className="space-y-3 text-xs">
      {spec.sections.map((section, index) => (
        <div key={index} className="space-y-1.5">
          <h3 className="font-medium text-subtle uppercase">{section.heading}</h3>
          <ul className="grid grid-cols-2 gap-x-3 gap-y-1">
            {section.items.map((item) => (
              <li key={item.label} className="flex items-start gap-2 text-secondary">
                <span className="mt-px">
                  <Swatch item={item} />
                </span>
                <span className="min-w-0 leading-snug">{item.label}</span>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </section>
  );
}
