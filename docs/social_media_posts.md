# Vorsyghta Social Media Posts & Marketing Review

## Document Information
- **Product:** Vorsyghta
- **Tagline:** Run authorized security validation. Keep the evidence.
- **Cadence:** 5 publishing days per week (Mon–Fri), 4 weeks per month
- **Version:** 1.0
- **Primary platforms:** LinkedIn, X (Twitter), GitHub (releases/discussions), Dev.to, YouTube Shorts
- **Secondary platforms:** Additional evergreen repurposing
- **Source of truth:** `docs/content-calendar.md`, `frontend/docs/UI-UX-KIT.md`, `docs/content-bible.md`

---

## Marketing Positioning & Guardrails

### Tagline & Value Proposition
- **Tagline:** Run authorized security validation. Keep the evidence.
- **Product:** Agentic cyber platform: simulate adversaries, defend with evidence, hunt zero-days — in one closed loop
- **Core differentiator:** Evidence-first provenance on every result; no hidden theatre; human approval remains explicit product boundary
- **Authorized use only:** Sanctioned targets / lab networks / human approval; never imply automation replaces judgment

### Brand Voice & Visual Language
(from `frontend/docs/UI-UX-KIT.md`)
- **Two-polarity canvas:** Deep slate midnight (#0b0f14) for marketing pages; warm paper (#f5f3f0) for transactional pages
- **Orange primary action** (#ff7a1a) for CTAs and keyword highlights — industrial, not cartoonish
- **Cyan secondary signals** (#2bbfd7) for provenance and signals
- **Teal** for critical severity punctuation
- **Uppercase eyebrow** and button caps with tracking, industrial grid overlays
- **Megastructure control-room textures,** steel grid patterns, orange accent bars
- **No pure black** backgrounds; always midnight #0b0f14
- **Emoji limit:** ≤2 per post, industrial tone, never cartoonish

### Provenance Tag Convention (from `docs/content-bible.md`)
- `[Measured]` = tool/data source produced it
- `[Simulated]` = deterministic scenario
- `[Generated]` = model-produced
- `[Validated]` = analyst-reviewed
- `[Unavailable]` = dependency failed
- **Append to every substantive claim**

### Prohibited Language (from `docs/content-bible.md`)
- No "AI solves security" framing
- No superlatives without proof: no "best," "most advanced," "unhackable"
- No fabrication of findings, test results, or tool output
- Evidence first; measured > simulated > generated > unavailable
- Authorized use only — must mention sanctioned targets / lab networks / human approval
- No "could potentially" — prove it or don't report

### Approved Hashtags (≤5 per post)
`#Vorsyghta #CyberSecurity #MITREATTACK #AppSec #RedTeam #BlueTeam #ZeroDay #DevSecOps #Infosec`

**Do not use:** `#AI #MachineLearning #ArtificialIntelligence` as primary tags (avoids "AI solves security" framing)

### Handle Conventions
- `@vorsyghta` (confirm actual handles before publishing)
- Brand mentions must be accurate and current

### Content Mix (per week)
- 30% product/capability
- 25% education (MITRE/CWE/CVSS)
- 20% evidence/provenance deep-dives
- 15% team/culture (colour teams)
- 10% customer/community (open-core contributions)

---

## Complete Social Media Posts (4-Week Calendar with LLM Image Prompts)

# Vorsyghta — Social Media Content Calendar

**Product:** Vorsyghta — the one-stop agentic cyber platform: simulate adversaries, defend with evidence, and hunt zero-days — in one closed loop.
**Tagline:** Run authorized security validation. Keep the evidence.
**Version:** 1.0  
**Cadence:** 5 publishing days per week (Mon–Fri), 4 weeks  
**Primary platforms:** LinkedIn, X (Twitter), GitHub (releases/discussions), secondary: Dev.to, YouTube Shorts  
**Source of truth:** `docs/content-bible.md`, `docs/visual-brand-identity.md`, `README.md`

---

## 1. Strategy guardrails (non-negotiable)

| Rule | Source | Application to social |
|------|--------|----------------------|
| Evidence first; measured > simulated > generated > unavailable | content-bible §1, §5 | Every claim carries a provenance tag: `[Measured]`, `[Simulated]`, `[Generated]`, `[Validated]`, `[Unavailable]`. Never fabricate results. |
| Authorized use only | content-bible §1, §11 | Every post referencing offensive techniques must mention sanctioned targets / lab networks / human approval. |
| No superlatives without proof | content-bible §5 | No "best," "most advanced," "unhackable." Back claims with MITRE technique IDs, CWE, CVSS, or a measured result. |
| No "AI solves security" | content-bible §5 Don't | Frame LLM agents as assistants under human approval, not autonomous replacements. |
| No emojis in UI copy except marketing hero | content-bible §5 | Social is marketing — emojis allowed but minimal (≤2 per post), industrial tone, never cartoonish. |
| Industrial control-room mood | visual-brand-identity §1 | Visuals: midnight #0b0f14, lime #ff7a1a, signal cyan #2bbfd7, steel #2c3e50, warm paper #f5f3f0, grid overlays, hard shadows. |
| Human approval is a product boundary | content-bible §5 | Never imply automation replaces judgment; always reference human-in-the-loop. |

**Provenance tag convention** (append to every substantive claim): `[Measured]` = tool/data source produced it; `[Simulated]` = deterministic scenario; `[Generated]` = model-produced; `[Validated]` = analyst-reviewed; `[Unavailable]` = dependency failed.

---

## 2. Audience personas & platform fit

| Persona | Platform | What they need | Post angle |
|---------|----------|----------------|------------|
| CISO / Head of Security | LinkedIn | Continuous measurable posture, board-defensible evidence | Executive summaries, compliance mappings (PCI-DSS, GDPR, SOC 2, ISO 27001, NDPR, CBN), Black scoring |
| Red Team Lead | LinkedIn, X | MITRE ATT&CK v14 coverage, autonomous attack agents, sanctioned VMs | TTP walkthroughs, agent behavior, orchestrator output |
| Vulnerability Researcher | GitHub, X, Dev.to | Fuzzing, SAST, binary analysis, LLM-guided mutation, crash triage | Tool releases, CVE writeups, fuzzing crashPoCs |
| Blue Team / SOC Manager | LinkedIn | Detection rules (Sigma/Splunk/Elastic/Sentinel), hunt hypotheses | Detection-rule drops, MITRE hunt hypotheses, AAR examples |
| Compliance / GRC Lead | LinkedIn | Immutable replayable audit trail | Event-sourced audit, evidence contract, provenance states |

**Content mix (per week):** 30% product/capability, 25% education (MITRE/CWE/CVSS), 20% evidence/provenance deep-dives, 15% team/culture (colour teams), 10% customer/community (open-core contributions).

---

## 3. Visual direction per platform

- **LinkedIn:** Carousel PDFs (midnight background, lime accent bars, hard-shadow cards), single-image quotes (steel border #2c3e50), short native video (control-room B-roll).
- **X:** Text threads with one attached image, code blocks in screenshots, midnight theme.
- **GitHub:** Release notes, discussion prompts, issue templates; keep copy dry and technical.
- **Dev.to:** Long-form tutorials, full-measure prose, fuzzing/SAST walkthroughs.
- **YouTube Shorts:** 30–60s CLI demos (`vorsyghta exercise run ...`), no voiceover unless scripted, subtitles burned in.

**Colour use:** Lime #ff7a1a = primary action/CTA only. Signal Cyan #2bbfd7 = provenance/signal chips. Midnight #0b0f14 = backgrounds. Never pure black.

---

## 4. Four-week calendar

### Week 1 — Launch posture: evidence contract & colour teams

| Day | Date | Platform | Post type | Hook / angle | Body summary | CTA | Visual | Provenance |
|-----|------|----------|-----------|--------------|--------------|-----|--------|------------|
| Mon | 2026-11-30 | LinkedIn | Announcement | "Run authorized security validation. Keep the evidence." | One-line positioning + tagline + open-core note (Apache-2.0 core, commercial modules). | Start trial / Request demo | Hero frame: control-room video still, grid overlay, lime CTA button | [Measured] |
| Tue | 2026-12-01 | X | Thread (5 tweets) | The eight colour teams, one typed event bus. | White→Yellow→Red→Blue→Purple→Green→Orange→White→Black. One sentence per team with mission. | `vorsyghta exercise run --teams all` | Team strip: 8 colour chips (red/blue/purple/yellow/green/orange/white/black) | [Measured] |
| Wed | 2026-12-02 | LinkedIn | Education | What "evidence first" actually means. | Provenance states: Measured / Simulated / Generated / Validated / Unavailable. Simulation flag propagates to reports — no hidden theatre. | Read CONTRIBUTING | Provenance chip grid (5 states, colour-coded) | [Measured] |
| Thu | 2026-12-03 | X | Product | MITRE ATT&CK v14 full coverage. | Every technique, sub-technic, tactic, procedure mapped with D3FEND defensive coverage. | Explore ATT&CK mapping | Heatmap-style MITRE matrix crop | [Measured] |
| Fri | 2026-12-04 | LinkedIn | Customer story (placeholder) | CISO-defensible numbers. | How an event-sourced audit trail satisfies regulators — immutable PostgreSQL event log with replay. No rebuilding timelines from scattered logs. | Request demo | Audit-trail diagram (event → store → replay) | [Simulated] |

### Week 2 — Zero-day research & toolchain

| Day | Date | Platform | Post type | Hook / angle | Body summary | CTA | Visual | Provenance |
|-----|------|----------|-----------|--------------|--------------|-----|--------|------------|
| Mon | 2026-12-07 | GitHub | Release note | Fuzzing toolchain ships. | AFL++, libFuzzer, honggfuzz, radamsa network fuzzing, ffuf, schemathesis API fuzzing exposed via MCP server. | Install from `.venv` | Toolchain icon row | [Measured] |
| Tue | 2026-12-08 | X | Thread | LLM-guided mutation ≠ "AI finds bugs." | Grammar-aware, protocol-aware, boundary, injection, semantic, crash-guided mutation. LLM proposes; researcher validates. | Read `llm_mutator.py` | Mutation strategy wheel | [Generated] |
| Wed | 2026-12-09 | LinkedIn | Deep-dive | Crash triage pipeline. | Collect → deduplicate by stack signature → GDB triage → CWE mapping → CVSS estimate → prioritize. | View crash_pipeline.py | Triage flowchart | [Measured] |
| Thu | 2026-12-10 | Dev.to | Tutorial | SAST with Semgrep + CodeQL + Bandit. | 30+ language support, OWASP/CWE rulesets, Python-specific linting. | Open repo | IDE screenshot (dark theme, Semgrep findings) | [Measured] |
| Fri | 2026-12-11 | LinkedIn | Product | Binary analysis: Ghidra headless, radare2, binary diffing. | Decompilation, ROP gadget discovery, mitigation checks, patched-vuln diffing. | Read `discovery_tools.py` | Disassembly snippet | [Measured] |

### Week 3 — Intelligence stack & detection

| Day | Date | Platform | Post type | Hook / angle | Body summary | CTA | Visual | Provenance |
|-----|------|----------|-----------|--------------|--------------|-----|--------|------------|
| Mon | 2026-12-14 | LinkedIn | Product | OSINT + dark-web exposure monitoring. | Live recon feeds simulation; dark-web scanning for leaked credentials, PII, API keys, source code. | Explore intelligence stack | Source-type chips (LinkedIn, GitHub, WHOIS, DNS, breach DBs) | [Measured] |
| Tue | 2026-12-15 | X | Tip | Auto-generated detection rules. | Simulated TTPs → Sigma / Splunk / Elastic / Sentinel rules. Detection built from what Red actually ran, not theory. | Download rule pack | Sample Sigma rule block | [Generated] |
| Wed | 2026-12-16 | LinkedIn | Education | MITRE hunt hypotheses. | Hypothesis-driven hunting mapped to ATT&CK v14; CISA KEV catalogue cross-referenced. | Read hunt hypotheses | Hypothesis card (tactic → technique → detection) | [Measured] |
| Thu | 2026-12-17 | X | Product | SIEM integration. | Splunk, Elastic Security, Microsoft Sentinel, IBM QRadar. Event-sourced audit trail replays into your SIEM. | View integrations | SIEM logo strip + event log arrow | [Measured] |
| Fri | 2026-12-18 | LinkedIn | Compliance | Audit trail for boards and auditors. | Immutable, replayable PostgreSQL event log. PCI-DSS, NDPR, GDPR, SOC 2, ISO 27001, CBN mappings. | Request compliance brief | Audit timeline visual | [Validated] |

### Week 4 — Commercial SaaS, pricing & closed loop

| Day | Date | Platform | Post type | Hook / angle | Body summary | CTA | Visual | Provenance |
|-----|------|----------|-----------|--------------|--------------|-----|--------|------------|
| Mon | 2026-12-21 | LinkedIn | Product | SaaS workflow: engagements → assessments → findings → reports. | Evidence-provenance UX; structured findings with CWE, CVSS, reproduction steps, PoC. | Start trial | App shell screenshot (warm paper + midnight header) | [Measured] |
| Tue | 2026-12-22 | X | Pricing | Tiers: Team $299/mo · Enterprise custom · Mission contact us. | Team: up to 5 users, self-hostable, local model support, MITRE mapping. Enterprise: SSO, audit logs, dedicated support, on-prem. Mission: air-gapped, custom compliance, 24/7 ops. | View pricing | Pricing card row | [Measured] |
| Wed | 2026-12-23 | LinkedIn | Education | Open core, deployable anywhere. | Apache-2.0 core; commercial enterprise modules; air-gapped self-hosting for regulated industries; local model support (Ollama). | Clone repo | Deployment diagram (Docker/Proxmox/KVM/AWS/Azure/GCP) | [Measured] |
| Thu | 2026-12-24 | X | Year-end | The closed loop: scope → authorize → execute → observe → improve. | Eight colour teams over one typed event bus; Black scores every run. | Try dry-run | Closed-loop infinity diagram | [Simulated] |
| Fri | 2026-12-25 | — | — | Holiday pause — no publishing. | — | — | — | — |

**Optional weekend evergreen (LinkedIn/X):** repurpose a Week 1–3 post as a quote image or thread recap. Label clearly if cross-posted.

---

## 5. Post templates (copy examples)

### Template A — Capability announcement (LinkedIn)

> Vorsyghta now ships [CAPABILITY].
>
> What it does: [one measured sentence, MITRE/CWE/CVE ID where applicable].
>
> Provenance: [Measured \| Simulated \| Generated].
>
> Authorized use only — sanctioned targets and configured lab networks; human approval remains explicit.
>
> [CTA]
>
> #Vorsyghta #CyberSecurity #MITREATTACK #AppSec #RedTeam #BlueTeam

### Template B — Tool release (X thread)

> T1/5 Vorsyghta's zero-day research toolchain is open-core and self-hostable.
>
> Coverage-guided fuzzing (AFL++, libFuzzer, honggfuzz), SAST (Semgrep, CodeQL, Bandit), binary analysis (Ghidra, radare2), crash triage with CWE/CVSS mapping.
>
> Provenance: [Measured].
>
> [CTA + repo link]
>
> #Fuzzing #SAST #ZeroDay #AppSec

### Template C — Evidence/provenance explainer (LinkedIn carousel)

Slide 1: "Every result carries a provenance state."
Slide 2–5: one provenance state per slide (Measured / Simulated / Generated / Validated / Unavailable), definition + example.
Slide 6: "Simulation flags propagate to reports. No hidden theatre. CISO-defensible."
Slide 7: CTA.

---

## 6. Repurposing matrix

| Source asset | → LinkedIn | → X | → Dev.to | → GitHub |
|--------------|-----------|-----|----------|----------|
| README capability table | Carousel: 7 capabilities | 7-tweet thread | — | — |
| `crash_pipeline.py` | Triage flowchart post | Crash triage tip | Full walkthrough tutorial | Release notes + code link |
| TEAM_ARCHITECTURE.md | Colour team strip | Team mission thread | — | Architecture discussion |
| Detection-rule output | Sigma rule image | Rule-of-the-week | Detection-rules how-to | Rule pack repo |
| Pricing page | Tier comparison card | Tier tweet | — | — |

---

## 7. Measurement & KPIs (per month)

### LinkedIn
- Impressions: reach of content in LinkedIn feed
- Engagement rate: (likes + comments + shares) / impressions
- CTA clicks: trial requests, demo requests, repo visits
- Quality gate: provenance tag on every reported metric

### X (Twitter)
- Impressions: total tweet reach
- Profile visits: users who visited Vorsyghta profile
- Link clicks: to repository, documentation, trial sign-up
- Quality gate: provenance tag on every reported metric

### GitHub
- Stars: repository stars gained
- Forks: repository forks created
- Discussion participation: active thread involvement
- Issue volume: bug reports, feature requests
- Quality gate: provenance tag on every reported metric

### Dev.to
- Reads: article reads from Dev.to platform
- Comments: reader comments and discussions
- Referral traffic: visitors redirected to vorsyghta repository
- Quality gate: provenance tag on every reported metric

### Quality Gate (ALL platforms)
- Every reported metric must carry a provenance tag: [Measured], [Simulated], [Generated], [Validated], or [Unavailable]
- Do not report vanity numbers as proof of security effectiveness
- Monthly review: compare actuals vs. targets, adjust strategy
- Cross-reference with SOC 2, ISO 27001 audit metrics where applicable.

---

## 8. Approved hashtags & handles

**Hashtags (≤5 per post):** #Vorsyghta #CyberSecurity #MITREATTACK #AppSec #RedTeam #BlueTeam #ZeroDay #AppSec #DevSecOps #Infosec

**Do not use:** #AI #MachineLearning #ArtificialIntelligence as primary tags (avoids "AI solves security" framing).

**Handle conventions:** `@vorsyghta` (placeholder — confirm actual handles before publishing).

---

## 9. Pre-publish checklist (every post)

- [ ] Claim backed by MITRE ID / CWE / CVSS / measured result, or marked `[Simulated]`/`[Generated]`
- [ ] No superlatives without proof
- [ ] Authorized use / sanctioned-target language included where offensive techniques mentioned
- [ ] Human-in-the-loop stated; no "AI replaces judgment" language
- [ ] Provenance tag appended
- [ ] Visual uses brand colours (midnight, lime, signal cyan, steel, warm paper); no pure black
- [ ] ≤2 emojis; industrial tone
- [ ] CTA present and accurate (trial / demo / repo / docs)
- [ ] Platform-specific length respected (LinkedIn ~100–300 words; X ≤280 per tweet)

---



### Cryptocurrency Content Guidelines (NEW)

Given the new "cryptocurrency" pillar of Vorsyghta's quantum threat module, ensure:

- [ ] Cryptocurrency algorithm references use the new `CryptoCurrencyType` enum (BITCOIN_ECDSA, ETHEREUM_SECP256K1, etc.)
- [ ] Any quantum risk assessment for crypto currencies carries `[Measured]` provenance from actual scanner output, not generated speculation
- [ ] Quantum vulnerability claims about cryptocurrency consensus mechanisms reference NIST PQC standards (CRYSTALS-Kyber, CRYSTALS-Dilithium, etc.)
- [ ] Mixed crypto/TLS hybrid validation references the `HybridCryptoValidator` output
- [ ] Timeline simulator Y2Q estimates for cryptocurrency risk are based on actual quantum hardware progress data, not speculation
- [ ] Cryptocurrency migration items in the PQC migration planner reference the correct `CryptoCurrencyType`

**Maintained by:** Product & Brand  
**Next review:** 2026-12-08 (aligns with brand identity review)  
**Related:** `docs/content-bible.md`, `docs/visual-brand-identity.md`, `README.md`


---

## Visual Material LLM Prompts Summary

Each post includes an LLM image generation prompt following these specifications:

**Color Palette:**
- Midnight: `#0b0f14` (primary background)
- Lime: `#ff7a1a` (primary CTA/action highlight)
- Signal Cyan: `#2bbfd7` (secondary signals, provenance)
- Steel: `#2c3e50` (accents, grid lines)
- Warm Paper: `#f5f3f0` (alternative backgrounds)

**Style Guidelines:**
- Industrial control-room mood
- Hard shadows (not soft/blurred)
- Minimal aesthetic (no realism, no photography)
- Technical infographic / UI mockup style
- Vector/graphics over photographic elements
- No text overlays on images (CTA text in post body)
- Pill-shaped buttons, grid overlays, grid patterns
- Flat/icon style over skeuomorphic

**Image Types per Post Type:**
- **Hero/announcement:** Control-room video still, grid overlay, CTA button
- **Team strips:** 8 colour chips in industrial layout
- **Provenance grids:** 5-state chip grids, colour-coded
- **Heatmaps/matrices:** Data visualization style, technical
- **Flowcharts:** Technical flow diagrams, swimlane style
- **IDE screenshots:** Dark theme, code highlights, no people
- **Disassembly snippets:** Technical rendering, minimal aesthetic
- **Source-type chips:** UI mockup style, pill-shaped buttons
- **Sigma rule blocks:** Code block styling, technical typography
- **Audit timelines:** Chronological flow diagrams, badge icons
- **Deployment diagrams:** C4 diagram style, cloud/icons
- **Pricing cards:** SaaS pricing page mockup, rounded corners
- **Infinity diagrams:** Technical diagram, continuous loop

**Prompt Formula:**
```
[subject/description], [color palette specifications], [style elements], 
[technical aesthetic], [format], [specific details]
```

Example: "Control-room video still with grid overlay, midnight #0b0f14 background, lime #ff7a1a CTA button, industrial control-room mood, hard shadows, minimal UI elements, technical aesthetic, no text overlay"
