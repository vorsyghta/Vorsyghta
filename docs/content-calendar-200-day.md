# Vorsyghta - 200-Day Social Media Content Calendar

**Product:** Vorsyghta - the one-stop agentic cyber platform: simulate adversaries, defend with evidence, and hunt zero-days - in one closed loop.
**Tagline:** Run authorized security validation. Keep the evidence.
**Version:** 1.0
**Span:** 200 calendar days = 28 weeks (≈ 28.5 weeks)
**Publishing cadence:** 5 publishing days per week (Mon-Fri) = 140 publishing slots; weekends = repurpose/rest
**Primary platforms:** LinkedIn, Instagram, Facebook, Substack
**Secondary platforms:** GitHub (releases/discussions), X (Twitter), YouTube Shorts
**Source of truth:** `docs/content-bible.md`, `docs/visual-brand-identity.md`, `docs/content-kpi-tracking.md`, `README.md`, `docs/architecture/TEAM_ARCHITECTURE.md`

---

## 1. Strategy guardrails (non-negotiable)

All rules inherited from `docs/content-bible.md` §1, §5, §11:

| Rule | Application to social |
|------|----------------------|
| Evidence first | Every claim carries a provenance tag: `[Measured]`, `[Simulated]`, `[Generated]`, `[Validated]`, `[Unavailable]`. Never fabricate results. |
| Authorized use only | Every post referencing offensive techniques must mention sanctioned targets / lab networks / human approval. |
| No superlatives without proof | No "best," "first," "only," "comprehensive" unless backed by a measured result. |
| Industrial tone | ≤2 emojis per post; brand colours (midnight, lime, signal cyan, steel, warm paper); no pure black. |
| Human-in-the-loop | No "AI replaces judgment" language; state human approval where relevant. |
| CTA present | Trial / demo / repo / docs link on every post. |
| Platform length | LinkedIn ~100-300 words; Substack 600-1,200 words; Instagram caption ≤150 words; Facebook ≤250 words; X ≤280 chars. |

---

## 2. Platform matrix - writing methods and media formats

| Platform | Role in mix | Writing method | Media format | Cadence | Length | Audience | Proof hook |
|----------|-------------|----------------|--------------|---------|--------|----------|------------|
| LinkedIn | Authority & demand gen | Problem → insight → evidence → CTA; first-person "we ran this exercise" narrative | Text post, carousel (PDF), native video, document post, image + text | 3×/week | 100-300 words | CISO, security engineering, red/blue team leads | `[Measured]` exercise scorecard, detection gap |
| Instagram | Visual proof & brand | 1-2 sentence hook caption; minimal text on-slide; story sequence | Reel (9:16), carousel (square), Story, brand-colour overlay | 2×/week | ≤150 words caption | Junior pentesters, students, security-curious | Lab screenshot, colour-team overlay, `[Simulated]` tag |
| Facebook | Community & reach | Community groups, longer captions, event promo | Image + text, group post, event, shared LinkedIn cross-post | 1×/week | ≤250 words | Local security meetups, broader infosec community | Webinar invite, Juice Shop lab event |
| Substack | Long-form thought leadership | Narrative arc: PROBLEM → INSIGHT → EVIDENCE → CTA; data-backed, measured/provenance | Long-form essay, data-heavy, changelog, research report | 1×/week | 600-1,200 words | Analysts, architects, security leadership | Full exercise write-up, MITRE ATT&CK v14 mapping |
| GitHub | Technical credibility | Release notes, discussion threads, changelog | Release, discussion, repo README, commit highlight | 1×/week (release-aligned) | Short | Developers, security engineers | New detector, open-source rule, `[Validated]` |
| X (Twitter) | Threads & real-time | Thread, short punchy, ≤280 chars per tweet | Thread, short text, image | 2×/week | ≤280 chars | Infosec practitioners, bug bounty hunters | Quick finding, tool tip, conference recap |
| YouTube Shorts | Visual demo | 60s screen-recorded demo, voiceover | Short (60s), screen record + brand overlay | 1×/week (biweekly pilot) | N/A | Visual learners, tool evaluators | Lab walkthrough, `[Simulated]` / `[Generated]` |

**Repurpose rule:** One Substack essay (1×/week) → 1 LinkedIn carousel → 1 Instagram Reel → 1 X thread → 1 Facebook group post. Never post identical copy verbatim across platforms; rewrite per platform method above.

---

## 3. Content pillars (mapped to Vorsyghta's seven capabilities)

| Pillar | Source capability | What it covers | Provenance default |
|--------|------------------|----------------|--------------------|
| P1 Adversary Simulation | Eight colour teams + exercise orchestrator | Red/blue/purple exercise runs, MITRE ATT&CK mapping, detection gaps | `[Measured]` / `[Simulated]` |
| P2 Intelligence Stack | Threat intel, TTPs, threat actors, campaigns | Threat actor profiles, TTP breakdowns, campaign analysis | `[Validated]` |
| P3 Zero-Day Research | Fuzzing/SAST/binary-analysis toolchain, LLM-guided mutation | Zero-day hunting, crash triage, responsible disclosure | `[Generated]` / `[Measured]` |
| P4 Quantum/PQC Readiness | Quantum/PQC readiness (partial), commercial SaaS in build | PQC migration, post-quantum crypto guidance | `[Generated]` |
| P5 Commercial SaaS | Commercial SaaS product, six simulation paradigms | Product releases, simulator paradigms, onboarding | `[Measured]` |
| P6 RL/RLHF & Guardrails | RL/RLHF, LLM security red teaming, guardrails MCP | LLM security, prompt-injection testing, guardrails | `[Simulated]` |
| P7 Compliance & Evidence | PCI-DSS, NDRP, GDPR, SOC 2, ISO 27001, CBN compliance mappings | Compliance scorecards, board reporting, evidence retention | `[Validated]` |

Every post must tag at least one pillar + one provenance tag.

---

## 4. Phase structure (28 weeks × 5 days = 140 publishing slots)

| Phase | Weeks | Days | Theme | Objective |
|-------|-------|------|-------|-----------|
| Phase 1 | 1-6 | 1-30 | Foundation & Credibility | Brand intro, problem awareness, MITRE ATT&CK v14, purple teaming |
| Phase 2 | 7-14 | 31-70 | Product & Capability Deep Dives | Colour teams, features, zero-day hunting, air-gapped mission tier |
| Phase 3 | 15-20 | 71-100 | Authority & Thought Leadership | Compliance mappings, research, threat intel, case studies |
| Phase 4 | 21-26 | 101-130 | Community & Proof | Customer stories, lab events, webinars, UGC, Juice Shop |
| Phase 5 | 27-28 | 131-140 (publishing days) | Future Direction & CTA | Roadmap, quantum/PQC, commercial SaaS, trial/demo CTAs |

*Note: 200 calendar days ≈ 28.5 weeks. Publishing days = Mon-Fri only = 140 slots. Weekend days (Weeks 1-28) are repurpose/rest. Calendar day 200 = 2026-06-16 if Day 1 = 2026-11-29; align actual dates at publish time.*

---

## 5. Week-by-week themes (28 weeks)

### Phase 1 - Foundation & Credibility (Weeks 1-6)

| Week | Days | Theme | LinkedIn | Instagram | Facebook | Substack |
|------|------|-------|----------|-----------|----------|----------|
| 1 | 1-5 | Brand intro: what Vorsyghta is | Product + tagline + CTA | Brand colour overlay + logo | Group intro post | "Why we built Vorsyghta" essay |
| 2 | 6-10 | Problem: annual pen-test vs continuous validation | "One phishing test once a year" vs closed loop | Reel: lab environment | Share week-1 LinkedIn | "The once-a-year pen test is dead" |
| 3 | 11-15 | MITRE ATT&CK v14 mapping | Detection coverage chart carousel | TTP technique cards | Event: ATT&CK review | "ATT&CK v14: what changed" |
| 4 | 16-20 | Purple teaming & AAR | Red vs blue vs purple workflow | Purple overlay graphic | Group discussion | "Purple team AAR anatomy" |
| 5 | 21-25 | Sanctioned targets & lab networks | Authorized use policy, Juice Shop | Lab screenshot `[Simulated]` | Lab event promo | "Authorized security validation only" |
| 6 | 26-30 | Evidence-first: measured > simulated | Provenance tag explainer | Evidence board photo | Share week-5 | "Measured vs simulated results" |

### Phase 2 - Product & Capability Deep Dives (Weeks 7-14)

| Week | Days | Theme | LinkedIn | Instagram | Facebook | Substack |
|------|------|-------|----------|-----------|----------|----------|
| 7 | 31-35 | Eight colour teams overview | Team taxonomy + roles | Colour team cards | Share week-7 | "The eight colour teams" |
| 8 | 36-40 | Exercise orchestrator | How orchestration works | Orchestrator UI screenshot | Group post | "Orchestrating colour-team exercises" |
| 9 | 41-45 | Zero-day hunting | Fuzzing/SAST/binary toolchain | Crash triage Reel | Share week-9 | "Zero-day research at Vorsyghta" |
| 10 | 46-50 | Air-gapped mission tier | Deployment in air-gapped env | Mission-tier graphic | Group post | "Air-gapped security validation" |
| 11 | 51-55 | Intelligence stack | Threat actor + TTP profile | Actor card carousel | Share week-11 | "Threat intel: [actor] TTPs" |
| 12 | 56-60 | Campaign analysis | Campaign record walkthrough | Campaign timeline | Group post | "Anatomy of a campaign" |
| 13 | 61-65 | RL/RLHF & LLM security | LLM red teaming, guardrails MCP | Prompt-injection Reel | Share week-13 | "LLM security: prompt injection" |
| 14 | 66-70 | Quantum/PQC readiness | PQC migration guide | Quantum graphic `[Generated]` | Group post | "Post-quantum readiness" |

### Phase 3 - Authority & Thought Leadership (Weeks 15-20)

| Week | Days | Theme | LinkedIn | Instagram | Facebook | Substack |
|------|------|-------|----------|-----------|----------|----------|
| 15 | 71-75 | Compliance mappings | PCI-DSS, NDRP, GDPR, SOC 2, ISO 27001 | Compliance card carousel | Share week-15 | "Compliance scorecards" |
| 16 | 76-80 | Board reporting | Board reporting templates | Report preview | Group post | "Board-ready security reporting" |
| 17 | 81-85 | Research & responsible disclosure | Disclosure process | Disclosure timeline | Share week-17 | "Responsible disclosure at Vorsyghta" |
| 18 | 86-90 | Case study: detection gap | Real detected gap `[Measured]` | Before/after graphic | Group post | "Closing a detection gap" |
| 19 | 91-95 | Six simulation paradigms | Paradigm comparison | Paradigm cards | Share week-19 | "Six ways we simulate" |
| 20 | 96-100 | Commercial SaaS readiness | SaaS in build `[Generated]` | SaaS UI preview | Group post | "The Vorsyghta SaaS roadmap" |

### Phase 4 - Community & Proof (Weeks 21-26)

| Week | Days | Theme | LinkedIn | Instagram | Facebook | Substack |
|------|------|-------|----------|-----------|----------|----------|
| 21 | 101-105 | Customer stories / lab events | Lab event recap `[Measured]` | Event photo carousel | Event promo | "Lab event: what we learned" |
| 22 | 106-110 | Webinar series | Webinar invite + replay | Webinar Reel | Event page | Webinar write-up |
| 23 | 111-115 | Juice Shop sanctioned target | OWASP Juice Shop walkthrough | Lab screenshot `[Simulated]` | Group post | "Juice Shop: our sanctioned target" |
| 24 | 116-120 | User-generated content | Community submission | Community photo | Share week-24 | "Community spotlight" |
| 25 | 121-125 | Changelog & product updates | Release notes carousel | Update graphic | Share week-25 | "Vorsyghta changelog: [month]" |
| 26 | 126-130 | Trust & evidence audit | Evidence-retention policy | Audit board photo | Group post | "How we keep the evidence" |

### Phase 5 - Future Direction & CTA (Weeks 27-28)

| Week | Days | Theme | LinkedIn | Instagram | Facebook | Substack |
|------|------|-------|----------|-----------|----------|----------|
| 27 | 131-135 | Roadmap: quantum/PQC + SaaS | Roadmap graphic `[Generated]` | Roadmap Reel | Share week-27 | "Vorsyghta roadmap 2027" |
| 28 | 136-140 | CTA: trial / demo / repo | Trial + demo + repo links | CTA graphic | Group post | "Try Vorsyghta" + closing essay |

---

## 6. Writing methods per platform

**LinkedIn** (3×/week): Open with a specific problem (one sentence). Follow with one insight. End with evidence (provenance tag) and one CTA. Use paragraphs of 1-3 sentences. No hashtag stuffing (max 3). Tag relevant team roles (analyst, viewer, pilot_sponsor from `frontend/src/lib/api/schemas.ts` role enum).

**Instagram** (2×/week): Visual-first. 1-2 sentence hook caption. Carousel slide text minimal. Reels: 60s screen-recorded lab demo with voiceover, brand-colour overlay, `[Simulated]`/`[Generated]` tag visible. Caption ≤150 words.

**Facebook** (1×/week): Community-group framing. Longer captions (≤250 words). Cross-post LinkedIn content rewritten for group tone. Event posts for labs/webinars.

**Substack** (1×/week): Narrative arc PROBLEM → INSIGHT → EVIDENCE → CTA. 600-1,200 words. Data-backed with provenance tags. Include one image/chart per essay. Publish same day weekly for cadence discipline.

**GitHub** (1×/week, release-aligned): Release notes, changelog, discussion threads. Link detector rules / open-source tooling. `[Validated]` provenance where applicable.

**X** (2×/week): Threads, ≤280 chars per tweet. Short punchy insights, tool tips, conference recaps. Link back to Substack/LinkedIn long-form.

**YouTube Shorts** (1×/week, biweekly pilot): 60s screen-recorded demos. Voiceover + brand overlay. `[Simulated]`/`[Generated]` disclosure in description.

---

## 7. Provenance tag usage examples

- `[Measured]` - "Red team exercise detected in 4.2 min; blue alert at 6.1 min. Detection gap 1.9 min." (from `evaluation_engine.py` scorecard)
- `[Simulated]` - Juice Shop lab walkthrough, authorized target only.
- `[Generated]` - Quantum/PQC roadmap graphic, commercial SaaS preview (in build).
- `[Validated]` - PCI-DSS / SOC 2 / ISO 27001 compliance mapping.
- `[Unavailable]` - Metric not yet instrumented (e.g., black team model not yet present per TEAM_ARCHITECTURE §8).

---

## 8. Measurement & KPI tie-in

KPIs live in `docs/content-kpi-tracking.md`; dashboard in `docs/dashboard-metrics.md`. Track per platform per week:
- LinkedIn followers (current +500 target), engagement rate, post impressions
- Substack subscribers (free + paid), open rate
- Instagram reach, Reel views, profile visits
- Facebook group members, post reach
- GitHub stars, discussion participation, release downloads
- CTA click-through to trial/demo/repo/docs

Review cadence: weekly (Mon) + month-end rollup. Do not backfill fabricated numbers (content-bible guardrail).

---

## 9. Pre-publish checklist (every post)

- [ ] No superlatives without proof
- [ ] Authorized use / sanctioned-target language where offensive techniques mentioned
- [ ] Human-in-the-loop stated; no "AI replaces judgment" language
- [ ] Provenance tag appended (`[Measured]` / `[Simulated]` / `[Generated]` / `[Validated]` / `[Unavailable]`)
- [ ] Visual uses brand colours (midnight, lime, signal cyan, steel, warm paper); no pure black
- [ ] ≤2 emojis; industrial tone
- [ ] CTA present and accurate (trial / demo / repo / docs)
- [ ] Platform-specific length respected

---

## 10. Maintenance

**Maintained by:** Product & Brand  
**Next review:** Aligns with brand identity review (2026-12-08)  
**Related:** `docs/content-bible.md`, `docs/visual-brand-identity.md`, `docs/content-calendar.md` (v1.0 pilot, 4-week), `docs/content-kpi-tracking.md`, `docs/dashboard-metrics.md`, `README.md`

This document replaces the 4-week pilot (`docs/content-calendar.md`) as the comprehensive 200-day deliverable across LinkedIn, Instagram, Facebook, Substack, GitHub, X, and YouTube Shorts.
ated]`
- Day 14: Poll — "How often does your team run adversarial simulations?"

Week 3 (Days 15–21): Product + pricing
- Day 15: Team/Enterprise/Mission tiers. `[Measured]`
- Day 16: Self-hostable + air-gapped + local models. `[Measured]`
- Day 17: Open core Apache-2.0 + commercial modules. `[Validated]`
- Day 18: GitHub repo star CTA + link.
- Day 19: Start trial / Request demo CTA post.
- Day 20: YouTube Short — 60s CLI exercise.
- Day 21: Week-3 roundup + provenance tag recap.

Week 4 (Days 22–28): Launch burst close + buffer
- Day 22: Customer/beta story template (if available, else `[Unavailable]`).
- Day 23: MITRE ATT&CK v14 coverage post.
- Day 24: Responsible disclosure workflow (`vorsyghta/research/`). `[Measured]`
- Day 25: Dev.to cross-post — fuzzing pipeline.
- Day 26: X thread — colour-team handoff.
- Day 27: Best-of Phase 1 carousel.
- Day 28: **Buffer day** — review KPIs, repurpose top 3 performers, plan Phase 2.

### Phase 2 — Capability proof (Days 29–70)

**Goal:** Prove eight colour teams + evidence contract with concrete examples.

Week 5–8 themes: Red/Blue/Purple deep dives, AARs, MITRE technique spotlights (T1566.001, T1059, etc.), detection-rule samples, human-in-the-loop emphasis.

Cadence per week:
- Monday: Colour-team spotlight (one team per week, rotating Red→Blue→Purple→Green).
- Tuesday: MITRE technique spotlight + detection rule.
- Wednesday: Substack deep-dive (AAR anatomy, evidence chain).
- Thursday: Case study / redacted finding (CWE + CVSS + repro steps).
- Friday: Poll + CTA (Request demo).

Buffer Day 56 (end of week 8): KPI review.

### Phase 3 — Beyond known CVEs (Days 71–112)

**Goal:** Establish zero-day research credibility.

Themes: Coverage-guided fuzzing, SAST, binary analysis, LLM-guided mutation, crash triage, responsible disclosure.

Cadence:
- Monday: Fuzzing/SAST pillar post (P3).
- Tuesday: Crash → triage example (sanitized). `[Measured]`
- Wednesday: Substack — LLM-guided mutation deep-dive.
- Thursday: Vulnerability researcher persona post (GitHub link).
- Friday: CVE/CWE/CVSS explainer + disclosure workflow.

Buffer Day 98: KPI review.

### Phase 4 — Open core & deployment (Days 113–154)

**Goal:** Win self-hostable / air-gapped / regulated-industry audience.

Themes: Docker deploy, local model support, air-gapped Mission tier, compliance mappings (PCI-DSS, NDPR, GDPR, SOC 2, ISO 27001, CBN).

Cadence:
- Monday: Deployment pillar post (P4).
- Tuesday: Compliance mapping post.
- Wednesday: Substack — air-gapped architecture.
- Thursday: Open-core vs commercial modules.
- Friday: Start trial / Request demo CTA.

Buffer Day 140: KPI review.

### Phase 5 — Continuous posture (Days 155–196)

**Goal:** CISO/board-defensible narrative; OSINT + ATT&CK + detection rules.

Themes: Live OSINT, dark-web exposure monitoring, MITRE ATT&CK v14 coverage, hypothesis-driven threat hunting, auto-generated detection rules.

Cadence:
- Monday: Continuous posture pillar post (P5).
- Tuesday: OSINT / exposure monitoring post.
- Wednesday: Substack — board-defensible metrics.
- Thursday: Detection rule + hunt hypothesis.
- Friday: Poll + CTA (View pricing / Request demo).

Buffer Day 196: KPI rollup + next-quarter planning (Day 200 = Wednesday 2027-06-16 final review).

---

## 9. Media formats & production checklist

| Format | LinkedIn | Instagram | Facebook | Substack | Production notes |
|--------|----------|-----------|----------|----------|------------------|
| Text post | ✅ 100–300w | ✅ caption ≤150w | ✅ 150–250w | — | Brand voice, provenance tag |
| Carousel (PDF/image) | ✅ | ✅ 3–7 slides | ✅ | ✅ embedded | Brand colours only |
| Reel / Short (<60s) | ✅ | ✅ primary | ✅ cross-post | ✅ embedded | CLI screen capture, sanitized |
| Single image | ✅ | ✅ | ✅ | ✅ | No pure black; Midnight Canvas |
| Poll | ✅ weekly | ✅ story | — | — | ≤4 options |
| Long-form article | — | — | — | ✅ 800–1400w | One CTA only |
| Downloadable PDF | ✅ link | — | — | ✅ download | AAR template, scenario schema |

**Pre-publish checklist (every post):**
- [ ] No superlatives without proof
- [ ] Sanctioned-target / lab-network / human-approval language where offensive techniques mentioned
- [ ] Provenance tag appended (`[Measured]`/`[Simulated]`/`[Generated]`/`[Validated]`/`[Unavailable]`)
- [ ] Human-in-the-loop stated; no "AI replaces judgment"
- [ ] Brand colours; no pure black
- [ ] ≤2 emojis (LinkedIn/Facebook/Substack), Instagram story exceptions allowed
- [ ] One accurate CTA (trial / demo / repo / docs)
- [ ] Platform length respected
- [ ] MITRE/CWE/CVSS IDs used where relevant

---

## 10. Measurement & KPIs

Track per phase, reviewed on buffer days (28, 56, 98, 140, 196) and Day 200:

| KPI | Target (by Day 200) |
|-----|---------------------|
| LinkedIn followers | +500 |
| LinkedIn engagement rate | ≥2% |
| Instagram followers | +400 |
| Reels average views | 1,000+ |
| Substack subscribers | +200 (free) |
| Substack open rate | ≥40% |
| Website referral traffic from social | +30% |
| Trial / demo requests attributable to social | 20+ |
| GitHub stars | +100 |
| Posts published (target 140) | 100% of plan |
| Provenance-tag compliance | 100% |
| Sanctioned-target-language compliance | 100% |

---

## 11. Roles & review cadence

- **Product & Brand:** owns this calendar, tone, brand colours, CTA accuracy.
- **Engineering:** supplies Measured/Validated evidence (CLI output, AARs, detection rules); reviews technical accuracy before publish.
- **Review cycle:** aligned with `docs/content-bible.md` next review (2026-12-08) and quarterly thereafter.
- **Buffer days (28, 56, 98, 140, 196, 200):** KPI rollup, repurpose top performers, retire underperforming formats.

---

## 12. Immediate next steps (Days 1–7)

1. Confirm Day 1 = Monday 2026-11-30 with Product & Brand.
2. Produce the Phase 1 asset set: 5 LinkedIn images, 3 Instagram Reels, 2 carousels, 1 Substack draft — all in brand colours.
3. Engineering to approve the sanitized CLI screen capture and redacted AAR excerpt.
4. Schedule posts in the social-management tool; set provenance-tag template.
5. Publish Day 1 post; verify CTA link (Start trial / Request demo / repo) resolves.

---

**Maintained by:** Product & Brand
**Next review:** 2026-12-08 (aligns with content-bible review)
**Related:** `docs/content-bible.md`, `docs/visual-brand-identity.md`, `docs/content-calendar.md` (v1.0, retired after Day 28), `README.md`, `AGENTS.md`
