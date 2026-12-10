# Instagram Carousel 2: "The Exercise Lifecycle" (9 slides)
**Hook:** HOW_TO_GET_RESULT + BEFORE_AFTER
**Dimensions:** 1080×1080 per slide

---

## Slide 1: Cover
```
┌─────────────────────────────────────────────────────────────┐
│  14 MINUTES. 8 TEAMS. MEASURED EVIDENCE.                    │
│                                                             │
│  `vorsyghta exercise run --teams all`                      │
│                                                             │
│  Swipe to see each team in action →                        │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 2: White Team (ROE)
```
┌─────────────────────────────────────────────────────────────┐
│  ⬜ WHITE TEAM: RULES OF ENGAGEMENT                          │
│                                                             │
│  🛡️ Fail-closed ROE gate                                     │
│    • No tool runs without authorization                      │
│    • Scope enforcement (IP ranges, domains, exclusions)     │
│    • Business hours / rate limiting / bandwidth caps        │
│                                                             │
│  📋 Authorization Check                                       │
│    • Written contract / SOW / Email authorization            │
│    • NDA signed • Insurance certificate                      │
│    • Authorized representative verified                      │
│                                                             │
│  ⚠️ If not authorized → NO TOOL RUNS. Period.               │
│                                                             │
│  Swipe →                                                   │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 3: Yellow Team (Infra)
```
┌─────────────────────────────────────────────────────────────┐
│  🟡 YELLOW TEAM: RANGE PROVISIONING                         │
│                                                             │
│  🏗️ Infrastructure as Code                                   │
│    • Proxmox VE • Libvirt/KVM • Docker • GNS3              │
│    • AWS/GCP/Azure (digital twin ingestion)                │
│                                                             │
│  🔒 Isolation                                                │
│    • Dedicated `vorsyghta-network`                          │
│    • No internet egress (configurable)                     │
│    • Snapshots before every exercise                        │
│                                                             │
│  ⚡ Provisioning Time: <2 minutes                           │
│                                                             │
│  Swipe →                                                   │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 4: Red Team (AI Attack)
```
┌─────────────────────────────────────────────────────────────┐
│  🔴 RED TEAM: AI ATTACK AGENT                               │
│                                                             │
│  🧠 pydantic-ai Planner (Azure gpt-4o)                     │
│    • Typed AttackPlan: phases, techniques, commands        │
│    • MITRE-mapped: T1566.001 → T1059.001 → T1003.001       │
│    • Objectives + success criteria + timeouts              │
│                                                             │
│  ⚙️ Orchestrator                                            │
│    • MITRE technique → tool mapping                         │
│    • Safety gate (fail-closed)                              │
│    • VM operator (Proxmox/KVM/Docker)                      │
│                                                             │
│  🔄 Adapter                                                 │
│    • Post-step analysis → command refinement               │
│    • Continue/stop decision                                 │
│    • Degraded flag if LLM unavailable                       │
│                                                             │
│  Swipe →                                                   │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 5: Blue Team (Real Detection)
```
┌─────────────────────────────────────────────────────────────┐
│  🔵 BLUE TEAM: REAL DETECTION                               │
│                                                             │
│  📡 Your Actual SIEM/EDR                                    │
│    • Splunk • Elastic Security • Microsoft Sentinel        │
│    • CrowdStrike • SentinelOne • Defender for Endpoint     │
│    • QRadar • Custom log sources                           │
│                                                             │
│  🚨 Real Alerts vs Real TTPs                                │
│    • Red executes T1566.001 → Blue generates alerts        │
│    • No simulation flags in detection path                  │
│    • Full telemetry captured                                │
│                                                             │
│  📊 Detection Coverage Measured                             │
│    • Technique-level: detected / missed / partial          │
│    • Tactic-level rollup                                    │
│    • Mean time to detection                                 │
│                                                             │
│  Swipe →                                                   │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 6: Purple Team (Correlation)
```
┌─────────────────────────────────────────────────────────────┐
│  🟣 PURPLE TEAM: CORRELATION ENGINE                         │
│                                                             │
│  🔗 Red TTP ↔ Blue Alert Correlation                        │
│    • Every Red technique mapped to Blue alerts              │
│    • Gap map: Detected / Missed / Partial                  │
│                                                             │
│  ⚡ Auto-Generation                                         │
│    • Sigma / Splunk SPL / Elastic EQL / Sentinel KQL       • Every rule: technique_id, tactic, FP_estimate, test_command │
│                                                             │
│  📊 Coverage Dashboard                                      │
│    • Real-time MITRE heatmap                                │
│    • Gap prioritization (risk × detectability)             │
│    • Trend lines over exercise history                      │
│                                                             │
│  Swipe →                                                   │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 7: Green Team (Remediation)
```
┌─────────────────────────────────────────────────────────────┐
│  🟢 GREEN TEAM: REMEDIATION TRACKING                        │
│                                                             │
│  🎫 Auto-Tickets with PoC                                   │
│    • Evidence-linked (exercise ID, step, command output)   │
│    • Technique ID + tactic + risk score                     │
│    • Verification workflow (fix → re-test → close)         │
│                                                             │
│  📈 Remediation Metrics                                     │
│    • Mean time to remediate (MTTR)                         │
│    • Re-test pass rate                                      │
│    • Regression detection                                   │
│                                                             │
│  🔗 Integrations                                            │
│    • Jira • GitHub Issues • GitLab • ServiceNow            │
│    • Custom webhook support                                 │
│                                                             │
│  Swipe →                                                   │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 8: Orange Team (Code Review)
```
┌─────────────────────────────────────────────────────────────┐
│  🟠 ORANGE TEAM: CODE REVIEW & ATTACK SURFACE               │
│                                                             │
│  🔍 Attack Surface Reduction                                │
│    • SAST (Semgrep, CodeQL, Bandit) on changed code        │
│    • Threat modeling for new features                      │
│    • Dependency analysis (supply chain)                    │
│                                                             │
│  🛡️ Pre-Release Gates                                      │
│    • Detection rule coverage for new endpoints             │
│    • Secrets scanning (trufflehog, gitleaks)               │
│    • Container image scanning (trivy, grype)               │
│                                                             │
│  📝 Threat Modeling                                         │
│    • STRIDE for new architectures                          │
│    • Data flow diagrams from code                          │
│                                                             │
│  Swipe →                                                   │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 9: White/Black Teams + Output
```
┌─────────────────────────────────────────────────────────────┐
│  ⬜⚫ WHITE/BLACK: VERIFY & SCORE + OUTPUT                    │
│                                                             │
│  ⬜ WHITE TEAM: VERIFY FIXES                                 │
│    • Re-run exercise against remediated environment        │
│    • Confirm gap closed (detection + prevention)           │
│    • Sign-off on remediation                                │
│                                                             │
│  ⚫ BLACK TEAM: BENCHMARK & SCORE                            │
│    • Detection rate: detected / total techniques           │
│    • Mean time to detect / respond / remediate             │
│    • False positive / negative rates                       │
│    • Exercise score: 0-10 (industry benchmarked)           │
│                                                             │
│  📦 OUTPUT ARTIFACTS                                        │
│    • `exercise_result.json` (full telemetry)               │
│    • AAR (HTML/CSV/JSON) — Executive + Technical          │
│    • Detection rules (Sigma/Splunk/Elastic/Sentinel)       │
│    • Compliance evidence package                           │
│    • Remediation tickets with PoC                          │
│                                                             │
│  ─────────────────────────────────────────────────────     │
│                                                             │
│  Run your first exercise:                                  │
│  `pip install vorsyghta && vorsyghta exercise run --teams all` │
│                                                             │
│  github.com/QuantumindSSI/Vorsyghta                        │
│                                                             │
│  #Vorsyghta #CyberSecurity #RedTeam #BlueTeam #PurpleTeam  │
└─────────────────────────────────────────────────────────────┘
```

---

## Carousel Settings
- **Format:** 9 slides, 1080×1080 each
- **Cover:** Slide 1
- **CTA:** Slide 9
- **Hashtags:** #Vorsyghta #CyberSecurity #RedTeam #BlueTeam #PurpleTeam #Exercise #ContinuousValidation #DetectionEngineering #MeasuredNotMarketing