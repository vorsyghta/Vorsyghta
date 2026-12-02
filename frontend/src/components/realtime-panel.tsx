"use client";

import type {
  IngestAllResponse,
  IngestDomainResult,
  JvmHypothesis,
} from "@/lib/api/schemas";
import {
  fetchRealtimeJvmHypotheses,
  fetchRealtimeStatus,
} from "@/lib/api/client";
import { formatDateTime } from "@/lib/format";
import { useEffect, useState } from "react";

const DOMAINS: { key: string; label: string }[] = [
  { key: "threat_hunting", label: "Threat Hunting (NVD/CISA KEV)" },
  { key: "threat_intel", label: "Threat Intel (MITRE/IOCs)" },
  { key: "engagement", label: "Engagement (Scope/Auth)" },
  { key: "attack_tracking", label: "Attack Tracking (Tools)" },
  { key: "disclosure", label: "Disclosure (CVD)" },
  { key: "core", label: "Core (Health/System)" },
];

function DomainChip({ status }: { status: string }) {
  const tone =
    status === "ok" ? "status-chip--good" : "status-chip--warn";
  return <span className={`status-chip ${tone}`}>{status}</span>;
}

function DomainCard({ item }: { item: IngestDomainResult }) {
  const meta = DOMAINS.find((d) => d.key === item.domain);
  return (
    <section className="data-panel data-panel--compact" aria-labelledby={item.domain}>
      <div className="data-panel__heading">
        <p className="card-kicker">{meta?.label ?? item.domain}</p>
        <h2 id={item.domain}>{item.items_ingested}</h2>
        <DomainChip status={item.status} />
      </div>
      {item.error ? (
        <p className="panel-footnote" style={{ color: "var(--color-danger)" }}>
          {item.error}
        </p>
      ) : null}
    </section>
  );
}

function HypothesisChip({ h }: { h: JvmHypothesis }) {
  const tone = h.in_kev ? "status-chip--warn" : "status-chip--good";
  return (
    <span className={`status-chip ${tone}`} style={{ fontSize: "0.7rem" }}>
      {h.cve_id} {h.in_kev ? "[KEV]" : ""} - {h.severity}
    </span>
  );
}

export default function RealtimePanel({ token }: { token: string }) {
  const [ingest, setIngest] = useState<IngestAllResponse | null>(null);
  const [hypotheses, setHypotheses] = useState<JvmHypothesis[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      setLoading(true);
      try {
        const [statusResult, hypoResult] = await Promise.all([
          fetchRealtimeStatus(token),
          fetchRealtimeJvmHypotheses(token),
        ]);
        if (cancelled) return;
        if (statusResult.ok) setIngest(statusResult.data);
        if (hypoResult.ok) setHypotheses(hypoResult.data);
      } catch {
        // degrade gracefully - real-time panel remains available empty
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [token]);

  const domains: IngestDomainResult[] = ingest?.domains
    ? Object.values(ingest.domains as Record<string, IngestDomainResult>)
    : [];
  const totalItems = ingest?.total_items ?? 0;
  const okDomains = domains.filter((d) => d.status === "ok").length;
  const lastRun = ingest?.last_run ? formatDateTime(ingest.last_run) : "-";

  if (loading) {
    return (
      <section className="data-panel realtime-panel" aria-labelledby="realtime-heading">
        <div className="data-panel__heading">
          <p className="card-kicker">Real-time data - Vorsyghta API</p>
          <h2 id="realtime-heading">Live threat data feed</h2>
        </div>
        <p className="panel-footnote">Loading live threat data</p>
      </section>
    );
  }

  return (
    <section className="data-panel realtime-panel" aria-labelledby="realtime-heading">
      <div className="data-panel__heading">
        <p className="card-kicker">Real-time data - Vorsyghta API</p>
        <h2 id="realtime-heading">Live threat data feed</h2>
        <span className={`status-chip ${ingest ? "status-chip--good" : "status-chip--warn"}`}>
          {ingest ? "ok" : "unavailable"}
        </span>
        <p className="panel-footnote">
          Six domains streamed live: threat hunting, threat intel, engagement, attack tracking,
          disclosure, core.
          {lastRun !== "-" ? ` Last ingest: ${lastRun}.` : ""}
        </p>
      </div>

      <div className="stat-grid">
        <div>
          <dt>Total items ingested</dt>
          <dd>{totalItems}</dd>
        </div>
        <div>
          <dt>Domains online</dt>
          <dd>{`${okDomains} / ${domains.length}`}</dd>
        </div>
      </div>

      <div className="realtime-domains">
        {domains.map((item) => (
          <DomainCard key={item.domain} item={item} />
        ))}
      </div>

      {hypotheses.length > 0 ? (
        <div className="realtime-hypotheses">
          <h3>JVM hunt hypotheses ({hypotheses.length})</h3>
          <div className="realtime-hypothesis-list">
            {hypotheses.map((h) => (
              <HypothesisChip key={`${h.cve_id}-${h.title}`} h={h} />
            ))}
          </div>
        </div>
      ) : null}
    </section>
  );
}
