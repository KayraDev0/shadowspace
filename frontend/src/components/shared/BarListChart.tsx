// Imports Recharts: only load this lazily.
import {
  Bar,
  BarChart,
  Cell,
  LabelList,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { CHART_AXIS_TICK, CHART_TOOLTIP, CHART_VALUE_LABEL } from "./chartTheme";

export interface BarListItem {
  key: string;
  label: string;
  count: number;
  color: string;
}

/** Horizontal bars with the value at the end of each bar. Fills its parent. */
export default function BarListChart({
  data,
  valueName,
  labelWidth = 64,
}: {
  data: BarListItem[];
  /** What the values count, shown in the tooltip. */
  valueName: string;
  labelWidth?: number;
}) {
  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={data} layout="vertical" margin={{ top: 0, right: 48, bottom: 0, left: 0 }}>
        <XAxis type="number" hide allowDecimals={false} />
        <YAxis
          type="category"
          dataKey="label"
          width={labelWidth}
          interval={0}
          axisLine={false}
          tickLine={false}
          tick={CHART_AXIS_TICK}
        />
        <Tooltip {...CHART_TOOLTIP} formatter={(value) => [String(value), valueName]} />
        <Bar dataKey="count" barSize={14} radius={[0, 4, 4, 0]} isAnimationActive={false}>
          {data.map((item) => (
            <Cell key={item.key} fill={item.color} />
          ))}
          <LabelList dataKey="count" position="right" {...CHART_VALUE_LABEL} />
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}
