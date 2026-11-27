"use client";
import { useEffect, useState } from "react";

import { getClientApiUrl } from "@/lib/api-url";

type TargetStatus = {
  connected: boolean;
  target_count: number;
};

export function AnalystActions() {
  const [status, setStatus] = useState<string | null>(null);
  const [traces, setTraces] = useState<string[]>([]);
  const [targetStatus, setTargetStatus] = useState<TargetStatus | null>(null);
  const [targetStatusError, setTargetStatusError] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const apiUrl = getClientApiUrl();
        const res = await fetch(`${apiUrl}/api/client-data/environments/`, {
          headers: { Accept: "application/json" },
          cache: "no-store",
          signal: AbortSignal.timeout(5_000),
        });
        if (!mounted) return;
        if (res.ok) {
          const data = await res.json();
          const count = Array.isArray(data.environments)
            ? data.environments.length
            : Array.isArray(data)
              ? data.length
              : 0;
          setTargetStatus({ connected: count > 0, target_count: count });
        } else {
          setTargetStatusError(`Environment check failed (${res.status})`);
        }
      } catch (err: unknown) {
        if (!mounted) return;
        setTargetStatusError(
          err instanceof Error &&
          (err.name === "TimeoutError" || err.name === "AbortError")
            ? "Environment check timed out"
            : "Environment check unavailable",
        );
      }
    })();
    return () => {
      mounted = false;
    };
  }, []);

  const run = async (team: string) => {
    if (!targetStatus?.connected) {
      setStatus("Action blocked: no connected target");
      setTraces((t) => [...t, "Rule enforced – actions require a connected target"]);
      return;
    }
    setStatus(`Starting ${team} team activity...`);
    setTraces([`Requesting ${team} team run`]);
    try {
      const apiUrl = getClientApiUrl();
      const res = await fetch(`${apiUrl}/api/exercises/run`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scenario_name: `${team} team exercise`,
          threat_type: "CUSTOM",
          teams: [team],
          target_systems: [],
          attack_vectors: [],
        }),
      });
      const data = await res.json();
      setStatus(`Exercise ${data.exercise_id ?? data.id ?? "unknown"} started`);
      setTraces((t) => [
        ...t,
        `Exercise ID: ${data.exercise_id ?? data.id ?? "unknown"}`,
        `Status: ${data.status ?? "unknown"}`,
      ]);
    } catch (err: unknown) {
      setStatus("Failed to start activity");
      setTraces((t) => [
        ...t,
        `Error: ${err instanceof Error ? err.message : String(err)}`,
      ]);
    }
  };

  const hasTarget = targetStatus?.connected ?? false;

  return (
    <div>
      <div className="button-row">
        <button
          className="button button--light"
          disabled={!hasTarget}
          onClick={() => run("red")}
        >
          Start Red Team Activity
        </button>
        <button
          className="button button--light"
          disabled={!hasTarget}
          onClick={() => run("blue")}
        >
          Start Blue Team Activity
        </button>
        <button
          className="button button--light"
          disabled={!hasTarget}
          onClick={() => run("purple")}
        >
          Start Purple Team Activity
        </button>
      </div>
      {!hasTarget && targetStatusError === null && (
        <p className="panel-footnote">
          Checking for connected targets…
        </p>
      )}
      {!hasTarget && targetStatusError !== null && (
        <p className="panel-footnote">
          {targetStatusError}. Actions require a connected target.
        </p>
      )}
      {targetStatus && hasTarget && (
        <p className="panel-footnote">
          {targetStatus.target_count} target(s) connected. Actions available.
        </p>
      )}
      {status && <p className="panel-footnote">{status}</p>}
      {traces.length > 0 && (
        <pre className="data-panel" style={{ whiteSpace: "pre-wrap" }}>
          {traces.join("\n")}
        </pre>
      )}
    </div>
  );
}
