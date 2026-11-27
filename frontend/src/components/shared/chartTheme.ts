/** Settings shared by every Recharts chart. */
export const CHART_TOOLTIP = {
  // Recharts gives the cursor rectangle a light grey stroke unless it is switched off.
  cursor: { fill: "rgba(255, 255, 255, 0.04)", stroke: "none" },
  contentStyle: {
    background: "var(--color-elevated)",
    border: "1px solid var(--color-border-hover)",
    borderRadius: 6,
    fontSize: 12,
  },
  itemStyle: { color: "var(--color-foreground)" },
  labelStyle: { color: "var(--color-secondary)" },
} as const;

export const CHART_AXIS_TICK = { fill: "var(--color-secondary)", fontSize: 12 } as const;

export const CHART_VALUE_LABEL = { fill: "var(--color-foreground)", fontSize: 12 } as const;
