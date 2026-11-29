type Bar = { label: string; value: number; color?: string };

const DEFAULT_COLOR = "#6b7280";

export function ChartBar({ bars, size = { width: 260, height: 120 } }: { bars: Bar[]; size?: { width: number; height: number } }) {
  if (bars.length === 0) {
    return (
      <svg width={size.width} height={size.height} role="img" aria-label="Empty bar chart">
        <text x={size.width / 2} y={size.height / 2} fontSize="12" textAnchor="middle" fill="#6b7280">
          No data
        </text>
      </svg>
    );
  }
  const max = Math.max(...bars.map((b) => b.value), 1);
  const padding = 40;
  const plotWidth = size.width - padding * 2;
  const plotHeight = size.height - padding;
  const step = plotWidth / bars.length;
  return (
    <svg width={size.width} height={size.height} role="img" aria-label="Bar chart">
      {bars.map((bar, i) => {
        const height = (bar.value / max) * plotHeight;
        const x = padding + i * step + step * 0.2;
        const y = size.height - padding - height;
        return (
          <g key={bar.label}>
            <rect x={x} y={y} width={step * 0.6} height={height} fill={bar.color ?? DEFAULT_COLOR} rx={2} />
            <text x={x + (step * 0.6) / 2} y={size.height - padding + 14} fontSize="10" textAnchor="middle" fill="#6b7280">
              {bar.label}
            </text>
          </g>
        );
      })}
    </svg>
  );
}
