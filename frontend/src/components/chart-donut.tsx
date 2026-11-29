type Segment = { label: string; value: number; color?: string };

const DEFAULT_COLOR = "#6b7280";

export function ChartDonut({ segments, size = 140 }: { segments: Segment[]; size?: number }) {
  const total = segments.reduce((s, v) => s + v.value, 0);
  if (total === 0 || segments.length === 0) {
    return (
      <svg width={size} height={size} viewBox="0 0 100 100" role="img" aria-label="Empty donut chart">
        <circle cx="50" cy="50" r="40" fill="none" stroke="#e5e7eb" strokeWidth="8" />
        <text x="50" y="55" fontSize="12" textAnchor="middle" fill="#6b7280">
          No data
        </text>
      </svg>
    );
  }
  let startAngle = -90;
  const paths = segments.map((seg) => {
    const sweepAngle = (seg.value / total) * 360;
    const endAngle = startAngle + sweepAngle;
    const startRad = (startAngle * Math.PI) / 180;
    const endRad = (endAngle * Math.PI) / 180;
    const largeArc = sweepAngle > 180 ? 1 : 0;
    const x1 = 50 + 40 * Math.cos(startRad);
    const y1 = 50 + 40 * Math.sin(startRad);
    const x2 = 50 + 40 * Math.cos(endRad);
    const y2 = 50 + 40 * Math.sin(endRad);
    startAngle = endAngle;
    return (
      <path
        key={seg.label}
        d={`M50 50 L${x1} ${y1} A40 40 0 ${largeArc} 1 ${x2} ${y2} Z`}
        fill={seg.color ?? DEFAULT_COLOR}
      />
    );
  });
  return (
    <svg width={size} height={size} viewBox="0 0 100 100" role="img" aria-label="Donut chart">
      {paths}
      <circle cx="50" cy="50" r="28" fill="#ffffff" />
      <text x="50" y="55" fontSize="14" fontWeight="600" textAnchor="middle" fill="#111827">
        {total}
      </text>
    </svg>
  );
}

export const CHART_COLORS: string[] = ["#2563eb", "#10b981", "#f59e0b", "#ef4444", "#8b5cf6", "#ec4899"];
