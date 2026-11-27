import Link from "next/link";

import { PublicFooter } from "@/components/public-footer";
import { PublicHeader } from "@/components/public-header";

const workflow = [
  ["01", "Scope", "Define the permitted target, exclusions, and assessment window."],
  ["02", "Authorize", "Keep human approval separate from technical execution."],
  ["03", "Execute", "Use bounded orchestration and command-safety checks."],
  ["04", "Observe", "Preserve source, timestamps, outcomes, and dependency state."],
  ["05", "Improve", "Review findings before publishing reports or remediation guidance."],
] as const;

const provenance = [
  ["Measured", "A named tool or data source produced the record."],
  ["Simulated", "A deterministic scenario produced the result."],
  ["Generated", "A model generated or summarized the content."],
  ["Validated", "An analyst reviewed the evidence and disposition."],
  ["Unavailable", "A dependency failed or did not return valid data."],
] as const;

export default function HomePage() {
  return (
    <div className="marketing-shell">
      <PublicHeader />
      <main id="main-content">
        <section className="hero section-dark">
          <div className="hero__grid" aria-hidden="true" />
          <video
            className="hero__video"
            autoPlay
            muted
            loop
            playsInline
            aria-hidden="true"
            poster="/videos/hero-poster.jpg"
          >
            <source src="/videos/hero.mp4" type="video/mp4" />
          </video>
          <div className="hero__content page-width">
            <div className="hero__copy">
              <p className="eyebrow"><span>Continuous validation</span> / evidence first</p>
              <h1>
                Prove your controls. Simulate real adversaries. Keep <mark>auditable evidence.</mark>
              </h1>
              <p className="hero__lead">
                Vorsyghta is the production-ready agentic platform for authorized red team exercises, threat intelligence, and zero-day research. Scope, execute, detect, and report with explicit provenance — self-hostable, MITRE-mapped, and built for regulated environments.
              </p>
              <div className="button-row">
                <Link className="button button--light" href="/start-trial">Start trial</Link>
                <a className="button button--outline-dark" href="mailto:commercial@vorsyghta.io">
                  Request demo
                </a>
              </div>
              <div className="hero__links">
                <a href="https://github.com/QuantmindSSI/Vorsyghta">View source on GitHub</a>
                <a href="https://github.com/QuantmindSSI/Vorsyghta/tree/master/docs">Read documentation</a>
              </div>
            </div>

            <aside className="evidence-contract" aria-label="Evidence contract">
              <div className="evidence-contract__topline">
                <span>Evidence contract</span>
                <span className="live-dot">Explicit states</span>
              </div>
              <dl>
                <div><dt>Scope</dt><dd>Required before execution</dd></div>
                <div><dt>Provenance</dt><dd>Named on every result view</dd></div>
                <div><dt>Model output</dt><dd>Not treated as evidence</dd></div>
                <div><dt>Dependency failure</dt><dd>Reported as unavailable</dd></div>
              </dl>
              <p className="evidence-contract__note">
                Interface contract, not a simulated assessment.
              </p>
            </aside>
          </div>
        </section>

        <section className="principle-strip" aria-label="Platform principles">
          <div className="page-width principle-strip__inner">
            <span>Self-hostable</span>
            <span>Local model support</span>
            <span>MITRE ATT&amp;CK mapping</span>
            <span>Open-core repository</span>
          </div>
        </section>

        <section className="section-light editorial-section" id="workflow">
          <div className="page-width split-heading">
            <div>
              <p className="eyebrow eyebrow--ink">The operating loop</p>
              <h2>From scoping to evidence, one reviewable workflow.</h2>
            </div>
            <p>
              Get board-ready proof in weeks, not months. Vorsyghta unifies authorization, execution, detection and reporting so security leaders can demonstrate control effectiveness continuously.
            </p>
          </div>
          <ol className="page-width workflow-grid reveal-stagger">
            {workflow.map(([number, title, description]) => (
              <li key={number} className="reveal-up">
                <span className="workflow-grid__number">{number}</span>
                <h3>{title}</h3>
                <p>{description}</p>
              </li>
            ))}
          </ol>
        </section>

        <section className="section-dark evidence-section" id="evidence">
          <div className="page-width evidence-layout">
            <div className="evidence-layout__intro">
              <p className="eyebrow">A vocabulary for proof</p>
              <h2>Every result is labelled. No ambiguity for auditors.</h2>
              <p>
                Vorsyghta classifies every finding as Measured, Simulated, Generated, Validated or Unavailable — so reports remain defensible and audit-ready.
              </p>
            </div>
            <div className="provenance-list reveal-stagger">
              {provenance.map(([title, description], index) => (
                <article key={title} className="reveal-fade">
                  <span className={`provenance-list__marker marker-${index + 1}`} aria-hidden="true" />
                  <div><h3>{title}</h3><p>{description}</p></div>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section className="section-warm capability-section">
          <div className="page-width">
            <p className="eyebrow eyebrow--ink">Production platform</p>
            <h2>Built for commercial teams, not experiments.</h2>
            <div className="capability-grid reveal-stagger">
              <article className="reveal-rise">
                <span>01 / Safety</span>
                <h3>Governance first</h3>
                <p>Scope approval, lab-network isolation, role-based access and command validation keep operations compliant and auditable.</p>
              </article>
              <article className="reveal-rise">
                <span>02 / Evidence</span>
                <h3>Structured reporting</h3>
                <p>Tool usage, findings, vulnerability reports and immutable audit trails provide board-ready evidence and compliance mapping.</p>
              </article>
              <article className="reveal-rise">
                <span>03 / Control</span>
                <h3>Deploy where you need</h3>
                <p>Self-host, air-gap or connect to your cloud. Bring your own LLM provider and keep data inside your perimeter.</p>
              </article>
            </div>
          </div>
        </section>

        <section className="section-light safety-section" id="safety">
          <div className="page-width safety-card">
            <div className="reveal-slide-right">
              <p className="eyebrow eyebrow--ink">Responsible by design</p>
              <h2>Built for production security teams.</h2>
            </div>
            <div className="reveal-slide-left">
              <p>
                Vorsyghta runs only on authorized scopes and lab networks. All actions are logged, scoped and human-approved — with no hidden attack controls in the UI.
              </p>
              <ul className="check-list">
                <li>Human approval for every exercise</li>
                <li>Fail-closed network boundaries</li>
                <li>No synthetic success masking</li>
              </ul>
            </div>
          </div>
        </section>

        <section className="final-cta section-dark">
          <div className="page-width final-cta__inner">
            <div className="reveal-up">
              <p className="eyebrow">Start with a trial</p>
              <h2>Prove security posture with evidence your board trusts.</h2>
            </div>
            <div className="button-row reveal-fade">
              <Link className="button button--light" href="/start-trial">Start trial</Link>
              <Link className="button button--outline-dark" href="/pricing">View pricing</Link>
            </div>
          </div>
        </section>
              
      </main>
      <PublicFooter />
    </div>
  );
}
