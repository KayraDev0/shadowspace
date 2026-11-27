/**
 * PNG export: the whole graph on the dark background, with a title and the legend below.
 * Phase 5 reports reuse `composePng`.
 */
import { GRAPH_COLORS, SHAPE_PATH, type GraphColors, type Shape } from "./model";

export interface LegendSwatch {
  label: string;
  shape?: Shape;
  fill: string;
  stroke: string;
  /** `dashed` for external targets, `line` for an edge sample. */
  style?: "solid" | "dashed" | "line";
}

export interface LegendSpec {
  title: string;
  sections: { heading: string; items: LegendSwatch[] }[];
}

const SCALE = 2;
const PAD = 24 * SCALE;
const ROW = 22 * SCALE;
const COLUMN = 240 * SCALE;
const SWATCH = 14 * SCALE;
const FONT = "Inter, ui-sans-serif, system-ui, sans-serif";

function drawSwatch(ctx: CanvasRenderingContext2D, item: LegendSwatch, x: number, y: number) {
  ctx.save();
  ctx.lineWidth = 1.5 * SCALE;
  ctx.strokeStyle = item.stroke;
  ctx.fillStyle = item.fill;
  if (item.style === "line") {
    ctx.beginPath();
    ctx.moveTo(x, y + SWATCH / 2);
    ctx.lineTo(x + SWATCH, y + SWATCH / 2);
    ctx.lineWidth = 2.5 * SCALE;
    ctx.stroke();
  } else {
    ctx.translate(x, y);
    ctx.scale(SWATCH / 24, SWATCH / 24);
    const path = new Path2D(SHAPE_PATH[item.shape ?? "ellipse"]);
    ctx.fill(path);
    if (item.style === "dashed") ctx.setLineDash([3, 2]);
    ctx.lineWidth = 2;
    ctx.stroke(path);
  }
  ctx.restore();
}

function legendHeight(spec: LegendSpec, columns: number): number {
  const rows = spec.sections.reduce(
    (total, section) => total + 1 + Math.ceil(section.items.length / columns),
    0,
  );
  return PAD * 2 + rows * ROW;
}

/** Draws title, graph and legend onto a new canvas. */
export async function composeCanvas(
  graph: Blob,
  title: string,
  legend: LegendSpec,
  colors: GraphColors = GRAPH_COLORS,
): Promise<HTMLCanvasElement> {
  const image = await createImageBitmap(graph);
  const width = Math.max(image.width, COLUMN * 3 + PAD * 2);
  const columns = Math.max(1, Math.floor((width - PAD * 2) / COLUMN));
  const header = PAD + 28 * SCALE;
  const height = header + image.height + legendHeight(legend, columns);

  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("canvas unavailable");

  ctx.fillStyle = colors.background;
  ctx.fillRect(0, 0, width, height);
  ctx.fillStyle = colors.label;
  ctx.font = `600 ${16 * SCALE}px ${FONT}`;
  ctx.textBaseline = "top";
  ctx.fillText(title, PAD, PAD);
  ctx.drawImage(image, Math.round((width - image.width) / 2), header);

  let y = header + image.height + PAD;
  ctx.strokeStyle = colors.edge;
  ctx.beginPath();
  ctx.moveTo(PAD, y - PAD / 2);
  ctx.lineTo(width - PAD, y - PAD / 2);
  ctx.stroke();
  for (const section of legend.sections) {
    ctx.fillStyle = colors.labelSecondary;
    ctx.font = `500 ${11 * SCALE}px ${FONT}`;
    ctx.fillText(section.heading.toUpperCase(), PAD, y);
    y += ROW;
    section.items.forEach((item, index) => {
      const x = PAD + (index % columns) * COLUMN;
      const rowY = y + Math.floor(index / columns) * ROW;
      drawSwatch(ctx, item, x, rowY);
      ctx.fillStyle = colors.label;
      ctx.font = `${12 * SCALE}px ${FONT}`;
      ctx.fillText(item.label, x + SWATCH + 8 * SCALE, rowY);
    });
    y += Math.ceil(section.items.length / columns) * ROW;
  }

  return canvas;
}

export async function composePng(
  graph: Blob,
  title: string,
  legend: LegendSpec,
  colors: GraphColors = GRAPH_COLORS,
): Promise<Blob> {
  const canvas = await composeCanvas(graph, title, legend, colors);
  return new Promise((resolve, reject) =>
    canvas.toBlob(
      (blob) => (blob ? resolve(blob) : reject(new Error("export failed"))),
      "image/png",
    ),
  );
}

export function download(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
