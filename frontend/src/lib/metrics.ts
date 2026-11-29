import type { AttackStats, ExerciseSummary, ToolUsage } from "@/lib/api/schemas";

export type Provenance = "Measured" | "Simulated" | "Generated" | "Validated" | "Unavailable";

export type MetricCard = {
  label: string;
  value: string;
  subtitle?: string;
  provenance: Provenance;
  available: boolean;
  trend?: "improving" | "stable" | "declining";
};

/** Safe percentage: returns available=false when denominator is zero/missing (guardrail 8: Unavailable is honest). */
export function pct(num: number | null, den: number | null): { value: number | null; available: boolean } {
  const d = den ?? 0;
  if (!d || d <= 0) return { value: null, available: false };
  return { value: Math.round(((num ?? 0) / d) * 1000) / 10, available: true };
}

export function countIf(records: ToolUsage[], pred: (r: ToolUsage) => boolean): number {
  return records.filter(pred).length;
}

export function distinctCount<T>(records: T[], key: (r: T) => string | null): number {
  const set = new Set<string>();
  for (const r of records) {
    const v = key(r);
    if (v) set.add(v);
  }
  return set.size;
}

/** Exercise metrics from AttackStats (no new instrumentation; all [Measured]). */
export function exerciseMetrics(stats: AttackStats): MetricCard[] {
  const comp = pct(stats.sequences_completed, stats.total_sequences);
  const fail = pct(stats.sequences_failed, stats.total_sequences);
  const abort = pct(stats.sequences_aborted, stats.total_sequences);
  return [
    {
      label: "Exercise completion rate",
      value: comp.available ? `${comp.value}%` : "—",
      subtitle: comp.available ? `${stats.sequences_completed} / ${stats.total_sequences}` : "No sequences recorded",
      provenance: "Measured",
      available: comp.available,
    },
    {
      label: "Exercise failure rate",
      value: fail.available ? `${fail.value}%` : "—",
      subtitle: fail.available ? `${stats.sequences_failed} / ${stats.total_sequences}` : "No sequences recorded",
      provenance: "Measured",
      available: fail.available,
    },
    {
      label: "Sequence abort rate",
      value: abort.available ? `${abort.value}%` : "—",
      subtitle: abort.available ? `${stats.sequences_aborted} / ${stats.total_sequences}` : "No sequences recorded",
      provenance: "Measured",
      available: abort.available,
    },
  ];
}

/** Tool metrics from AttackStats + ToolUsage (all [Measured]). */
export function toolMetrics(stats: AttackStats, usage: ToolUsage[]): MetricCard[] {
  const success = pct(stats.successful_tool_usage, stats.total_tool_usage);
  const timeout = pct(countIf(usage, (r) => r.timed_out), stats.total_tool_usage);
  const mitre = pct(distinctCount(usage, (r) => r.mitre_technique_id), stats.total_tool_usage);
  const simLink = pct(countIf(usage, (r) => Boolean(r.simulation_id)), stats.total_tool_usage);
  const agentOrigin = pct(
    countIf(usage, (r) => /agent|autonomous|llm/i.test(r.invocation_source ?? "")),
    stats.total_tool_usage,
  );
  const completedWithDuration = usage.filter((r) => r.success && r.duration_seconds != null);
  const meanDuration =
    completedWithDuration.length > 0
      ? completedWithDuration.reduce((a, b) => a + (b.duration_seconds ?? 0), 0) /
        completedWithDuration.length
      : null;

  return [
    {
      label: "Tool success rate",
      value: success.available ? `${success.value}%` : "—",
      subtitle: success.available ? `${stats.successful_tool_usage} / ${stats.total_tool_usage}` : "No tool records",
      provenance: "Measured",
      available: success.available,
    },
    {
      label: "Tool timeout rate",
      value: timeout.available ? `${timeout.value}%` : "—",
      subtitle: timeout.available ? `${countIf(usage, (r) => r.timed_out)} / ${stats.total_tool_usage}` : "No tool records",
      provenance: "Measured",
      available: timeout.available,
    },
    {
      label: "MITRE technique coverage",
      value: mitre.available ? `${mitre.value}%` : "—",
      subtitle: mitre.available ? `${distinctCount(usage, (r) => r.mitre_technique_id)} distinct` : "No tool records",
      provenance: "Measured",
      available: mitre.available,
    },
    {
      label: "Simulation linkage rate",
      value: simLink.available ? `${simLink.value}%` : "—",
      subtitle: simLink.available ? `${countIf(usage, (r) => Boolean(r.simulation_id))} / ${stats.total_tool_usage}` : "No tool records",
      provenance: "Measured",
      available: simLink.available,
    },
    {
      label: "Agent-origin rate",
      value: agentOrigin.available ? `${agentOrigin.value}%` : "—",
      subtitle: agentOrigin.available
        ? `${countIf(usage, (r) => /agent|autonomous|llm/i.test(r.invocation_source ?? ""))} / ${stats.total_tool_usage}`
        : "No tool records",
      provenance: "Measured",
      available: agentOrigin.available,
    },
    ...(meanDuration != null
      ? [
          {
            label: "Mean tool duration",
            value: `${meanDuration.toFixed(1)}s`,
            subtitle: `${completedWithDuration.length} completed records`,
            provenance: "Measured" as Provenance,
            available: true,
          },
        ]
      : []),
  ];
}

/** Exercise-detail metrics from ExerciseList (analyst+ only; 403 for viewer/pilot_sponsor). */
export function exerciseDetailMetrics(exercises: ExerciseSummary[]): MetricCard[] {
  const total = exercises.length;
  const aar = pct(exercises.filter((e) => e.has_aar).length, total);
  const scored = pct(exercises.filter((e) => e.has_score).length, total);
  const redStages = exercises.reduce((a, b) => a + b.red_team_stages, 0);
  const blueAlerts = exercises.reduce((a, b) => a + b.blue_team_alerts, 0);
  const ratio = pct(blueAlerts, redStages);
  return [
    {
      label: "Blue alert-to-stage ratio",
      value: ratio.available ? `${ratio.value}%` : "—",
      subtitle: ratio.available ? `${blueAlerts} / ${redStages}` : "No exercise records",
      provenance: "Measured",
      available: ratio.available,
    },
    {
      label: "AAR coverage",
      value: aar.available ? `${aar.value}%` : "—",
      subtitle: aar.available ? `${exercises.filter((e) => e.has_aar).length} / ${total}` : "No exercise records",
      provenance: "Measured",
      available: aar.available,
    },
    {
      label: "Scored exercise rate",
      value: scored.available ? `${scored.value}%` : "—",
      subtitle: scored.available ? `${exercises.filter((e) => e.has_score).length} / ${total}` : "No exercise records",
      provenance: "Measured",
      available: scored.available,
    },
    {
      label: "Detection gap",
      value: total > 0 ? `${redStages - blueAlerts}` : "—",
      subtitle: `${redStages} stages - ${blueAlerts} alerts`,
      provenance: "Measured",
      available: total > 0,
    },
  ];
}

export function onboardingMetrics(data: { review?: { terms_accepted?: boolean; acceptable_use_accepted?: boolean } | null; profile?: unknown } | null): MetricCard[] {
  const activated = Boolean(data?.review?.terms_accepted && data?.review?.acceptable_use_accepted);
  return [
    {
      label: "Onboarding activation rate",
      value: activated ? "100%" : "0%",
      subtitle: activated ? "Workspace activated" : "Workspace not activated",
      provenance: "Measured",
      available: true,
    },
  ];
}

export function billingMetric(billing: { status: string; entitled: boolean } | null): MetricCard {
  const entitled = Boolean(billing?.entitled);
  return {
    label: "Entitlement health",
    value: entitled ? "Entitled" : "Not entitled",
    subtitle: billing?.status ?? "unknown",
    provenance: "Measured",
    available: true,
  };
}

export function healthMetric(result: { status: string; components: Record<string, string> } | null): MetricCard {
  const healthy = result?.components ? Object.values(result.components).every((s) => s === "healthy") : false;
  const total = result?.components ? Object.keys(result.components).length : 0;
  const up = result?.components ? Object.values(result.components).filter((s) => s === "healthy").length : 0;
  return {
    label: "System health",
    value: healthy ? "Healthy" : total > 0 ? "Degraded" : "—",
    subtitle: total > 0 ? `${up} / ${total} components healthy` : "No component data",
    provenance: "Measured",
    available: total > 0,
  };
}
