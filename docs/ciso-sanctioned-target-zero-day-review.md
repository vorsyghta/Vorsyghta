**Classification:** Internal — security engineering
**Audience:** CISO, VP Engineering, risk owners
**Scope:** Vorsyghta sanctioned-target review, 2026-12-11
**Prepared by:** Vorsyghta security engineering

---

## 1. Executive summary

We commissioned Vorsyghta's red-team engine to assess its own sanctioned targets
for zero-day exposure. **The finding is not a vulnerability in the target — it is
a defect in the reporting pipeline that produced false confidence while hiding a
real, measurable exposure.**

Three facts, in priority order:

1. **No zero-day exposure exists on the sanctioned target set**, and none can.
   Both targets ship with deliberately planted vulnerabilities by design. Any
   finding against them is expected ground truth, not novel risk. **Do not
   interpret a non-empty report from these targets as security coverage of
   anything real.**

2. **The pipeline produced a false-negative class of error.** A run against
   OWASP Juice Shop reported a single informational finding while the target was
   simultaneously leaking on four endpoints, including full unauthenticated
   operational telemetry. Three of seven in-scope attack techniques never
   executed and were silently marked "skipped." The system reported *less* than
   it actually found and gave no signal that it had under-reported.

3. **The defect is fixed and verified end-to-end.** After remediation the same
   scenario executes 7 of 7 techniques, and the previously invisible exposure now
   appears as a **medium CWE-200 finding (CVSS 5.3)** with evidence attached.

The residual risk from this operation is *not* the target. It is that a platform
we intend to use for client-facing security reporting was capable of under-
reporting without indicating it had done so.

---

## 2. What was tested

| Target | Image | Purpose of target | Relevant to zero-day risk |
|---|---|---|---|
| Altoro Mutual | `eystsen/altoro` | Deliberately vulnerable training bank | No — planted bugs |
| OWASP Juice Shop | `bkimminich/juice-shop` | Deliberately vulnerable training app, ~100 documented challenges | No — planted bugs, public scoreboard |

Testing was performed through Vorsyghta's own canonical path (scenario YAML →
`AttackOrchestrator` → fail-closed safety gate → internal tool server) against
containerized instances carrying the `com.vorsyghta.role: sanctioned-target`
label with `authorization: training-use-only`.

---

## 3. The finding: false-negative reporting

### 3.1 What the report said

```
Total steps:  7   Executable: 4   Skipped: 3
Findings: 1
INFO  Open network port  CWE-1327  CVSS 0.0
```

One informational finding, from a single nmap line. Nothing else.

### 3.2 What was actually exposed

Direct probes against the same target, same window, confirmed four exposures:

| Endpoint | Status | Exposure | Risk class |
|---|---|---|---|
| `/api/Challenges` | 200 | Full challenge inventory with descriptions and remediation URLs, unauthenticated | CWE-200 information disclosure |
| `/metrics` | 200 | ~26 KB unauthenticated Prometheus telemetry (request/error histograms) | CWE-200 information disclosure |
| `/ftp/` | 200 | Open directory listing | CWE-200 / CWE-548 |
| `/swagger.yml` | 200 | Complete API schema | CWE-200 information disclosure |

The scenario under test explicitly declared a target category of
"Sensitive Data Exposure" and listed the tools intended to detect it. The
exposure was present, the tooling existed, the mapping named it — and the
report said nothing.

### 3.3 Root cause

Two compounding defects, neither of which raised an alert:

- **Three in-scope attack techniques had no tool mapping.** The engine silently
  marked them "skipped" and moved on. A skipped step looked identical to a step
  that ran and found nothing.
- **No capability to classify HTTP response bodies.** Every executable technique
  resolved to a network-layer tool (`nmap`, `nikto`). Nothing fetched a response
  body, and the classifier had no rules for one. The pipeline was therefore
  *structurally incapable* of reporting the exact exposure class the scenario
  was designed to measure — while still returning a clean-looking result.

This is the characteristic that should concern a risk owner: the failure produced
no error, no warning, and no partial result. It produced a report that looked
complete.

### 3.4 Adjacent defects found in the same review

Two further issues, both fixed, both of a class that produces clean-looking output
while being non-functional:

- **A URL-targeting bug that silently scanned the wrong machine.** HTTP tools
  received the verbatim target string, so a URL target made the tool server
  resolve its own hostname and scan its own loopback — while the step was recorded
  as successful with zero findings.
- **A disabled research toolchain.** The platform advertises a fuzzing and
  reverse-engineering toolchain that the deployed image could not execute, blocked
  independently by two gates: the container lacked binaries the allowlist granted,
  and the allowlist itself had not been updated. An allowlist listing tools the
  image does not contain is indistinguishable from a working control until someone
  tries to use it.

---

## 4. Remediation and verification

The reporting defect is fixed. Verification, measured rather than asserted:

| Metric | Before | After |
|---|---|---|
| Techniques executed | 4 of 7 | **7 of 7** |
| Steps silently skipped | 3 | **0** |
| Successful steps | 4/4 | **7/7** |
| Findings reported | 1 (informational) | **2, including one medium** |
| Highest severity reported | info | **medium (CWE-200, CVSS 5.3)** |
| Ingest of HTTP-body evidence | none | **operational** |

Supporting changes: the previously unmapped techniques now map to real tools
(`nuclei`, `curl`); HTTP tools receive a correctly scheme-qualified URL while
network tools receive a bare host, with the port preserved; duplicate findings
for a single exposure are suppressed; severity is independent of whether a
metrics dump carries its comment lines; and the missing research binaries and
allowlist entries are reconciled and verified present in the running image.

Verified by re-running the full pipeline: all seven steps succeeded, the medium
CWE-200 exposure appears in the generated client report with its evidence line,
and the classifier correctly reports nothing for 404/401 responses and for
legitimate HTML pages.

---

## 5. Risk assessment and decisions required

**Residual risk: MEDIUM, and it is not about the target.** The exposure itself
is a training application that is *designed* to leak. The material risk is:

> A platform intended to produce client-facing security reports could
> under-report exposures without any indication that it had done so.

That is a compounding risk. Anyone relying on a clean report from this pipeline
before this fix would have drawn an incorrect conclusion and had no signal that
the conclusion was wrong.

**Mitigations completed:** the four defect classes above are fixed and verified.

**Mitigations recommended, not yet implemented:**

1. **Fail loudly on skipped steps.** A scenario that declares N techniques and
   executes fewer than N must surface that in the report, not bury it in a
   summary box. Currently it prints `Skipped: 3` and proceeds.
2. **Coverage check against the scenario's own declared categories.** The
   template listed "Sensitive Data Exposure" with named tools; comparing
   declared categories against classifier rules would have caught this gap
   before any scan ran. This check is cheap and should be a release gate.
3. **Treat allowlist/image drift as a defect.** Add a test asserting every
   allowlisted binary is actually present in the tool-server image.
4. **Do not report zero-day claims from sanctioned training targets.** These
   targets validate pipeline recall against known ground truth. Zero-day work
   requires real software under a real engagement via the platform's
   `engagement.py` and `disclosure.py` workflows. This should be explicit in
   client-facing documentation to prevent over-claiming.

**Decision required from you:** whether items 1–4 become release gates for the
reporting pipeline, or remain known limitations with documented caveats.

### 5.1 Test-suite status — read before quoting a green figure

The red-team test suite is **not** clean. On the seven red-team test files
specifically, current state is **44 failed / 165 passed**. This was confirmed as
pre-existing at the commit where the fix landed, by stashing the change and
re-running at pristine `HEAD` to get a byte-identical result.

Any broader count quoted as "tests pass" reflects a different selection scope,
not a clean red-team suite. Sample failures include a missing technique mapping
and a constructor-signature mismatch in the rules-of-engagement error type —
both in areas this work touched. These should be triaged before the suite is
treated as green.

---

## 6. Bottom line

There are no zero-days on Vorsyghta's sanctioned targets, and there never will
be. That is a property of the targets, not a result. The actionable outcome of
this operation is that the reporting pipeline is now honest about what it
examined and what it found: 7 of 7 techniques executed, and a medium CWE-200 with
evidence where previously there was a single informational line.

The critical exposure is a defect in the sensor, not in the thing it was pointed
at. That defect is fixed and verified. The remaining work is making sure the
failure mode it exposed — silent under-reporting — cannot recur unnoticed.