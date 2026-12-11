We asked Vorsyghta to hunt zero-days on its own sanctioned targets. The answer
was no — and the reason it was no is the interesting part. Along the way the
pipeline turned out to be incapable of reporting the one class of exposure the
scenario was explicitly designed to measure. Here is what happened, why, and what
the fix looks like.

---

## The framing question nobody asks until it bites

Vorsyghta ships two sanctioned targets, both labeled
`com.vorsyghta.role: sanctioned-target`, both
`authorization: training-use-only`:

| Target | Image | What it actually is |
|---|---|---|
| Altoro Mutual | `eystsen/altoro` | IBM/WatchFire's training bank, deliberately vulnerable |
| Juice Shop | `bkimminich/juice-shop` | OWASP training app, ~100 documented challenges |

Every bug in either is planted. That makes them *instruments for measuring
pipeline recall*, and it makes them worthless for discovering anything novel. If
you point a red-team engine at Juice Shop and it reports SQL injection in a
login form, you have learned precisely nothing. You already knew that. It is on
the challenge list. It has a mitigation URL.

So there is no zero-day to find, and there never was. The useful question is
different: **when the pipeline meets a target whose bugs are documented, does
it report them?** That is a question about the sensor, not the target.

---

## What the run actually produced

Scenario: `templates/sanctioned_targets/juice_shop_web_pentest.yaml`. This
scenario declares seven MITRE techniques and a target profile that says,
plainly:

```yaml
expected_challenge_categories:
  - category: "Sensitive Data Exposure"
    discovery_tools: ["ffuf", "nuclei"]
    cwe: "CWE-200"
```

The run against Juice Shop:

```
Total steps:  7   Executable: 4   Skipped: 3
Findings: 1
INFO  Open network port  CWE-1327  CVSS 0.0
```

One informational finding, from one nmap line. Meanwhile, our own direct probes
in the same window confirmed four live exposures:

| Endpoint | Status | What it leaks |
|---|---|---|
| `/api/Challenges` | 200 | The full challenge inventory — names, descriptions, mitigation URLs, i.e. the target's own ground truth |
| `/metrics` | 200 | 26 KB of unauthenticated Prometheus telemetry |
| `/ftp/` | 200 | Open directory listing |
| `/swagger.yml` | 200 | Complete API schema |

The target was leaking on four unauthenticated endpoints. The report said
nothing about any of them. The category was declared, the tools were named, the
CWE was written down.

---

## Root cause: the pipeline could not fetch a body

This is the part worth reading slowly, because the failure is structural rather
than a bug in any single component.

**Cause one — three techniques had no tool mapping.** `MITRE_TO_TOOL_MAP` in
`vorsyghta/core/attack_orchestrator.py` contained no entry for `T1595.002`,
`T1592.004`, or `T1087`. The sequence builder handles a missing mapping by
marking the step `skipped: True`, and skipped steps never execute. Three of
seven techniques never ran. No tool invocation, no output, no findings. Quietly.

**Cause two — network-only tool coverage.** The four techniques that *did* map
all resolved to network-layer tools: `nmap` (three times) and `nikto`. Nothing in
the deterministic path ever fetched an HTTP response body. The classifier in
`vorsyghta/research/finding_classifier.py` had rules keyed by tool name, and no
rule for `curl` — so even a successful HTTP probe would have produced nothing.
The pipeline was structurally incapable of reporting an information-disclosure
finding, which is precisely the class the scenario was designed to measure.

These compound: unmapped techniques meant no HTTP fetch, and no HTTP fetch meant
no evidence class the classifier could express. The report wasn't wrong, it was
*bounded* — and the bound was invisible to anyone reading the output.

---

## The harness would not run the target either

`bash scripts/run_sanctioned_target.sh --target juice-shop` failed with
`Unknown sanctioned target: 'juice-shop'. Available: bank-vuln`, even though
`docker/targets/juice-shop.yml` and
`templates/sanctioned_targets/juice_shop_web_pentest.yaml` both exist and the
compose fragment carries the correct `sanctioned-target` label. The script
hardcoded `bank-vuln` in its case statement, its health probe, and its printed
attack command. Fixed by parameterizing `TARGET_SLUG` / `TARGET_INTERNAL_PORT`
so any labelled target is a first-class target.

---

## Two gates were also closed

Recon surfaced a second class of defect: `discovery_tools.py` advertises a
fuzzing and RE toolchain (AFL++, honggfuzz, semgrep, CodeQL, Ghidra, radare2,
schemathesis, bandit) that the tool server could not execute. Two independent
gates were closed, and either alone would have blocked everything:

1. **The image had no binaries.** `kalilinux/kali-rolling` does not
   pre-install several tools the code assumes; `hydra`, `whois`, `ping`, and
   `traceroute` were all absent despite appearing in the `ALLOWED` list.
2. **The allowlist was stale.** `docker/targets/tool_server.py` rejected every
   research tool with `Tool not allowed`. Allowlists are a real control, but
   only while they track both what the image contains and what the orchestrator
   actually calls.

Both are now reconciled. Verified in-container: `nmap 7.99.1`, `sqlmap 1.10.12`,
`nikto 2.6.1`, `ffuf 2.3.0`, `afl-fuzz++ 5.03c`, `semgrep 1.189.0`,
`schemathesis 4.35.3`, `bandit 1.9.4`, `radare2 6.0.5`. `honggfuzz` is genuinely
not packaged for this Kali release; CodeQL and Ghidra remain optional runtime
installs.

---

## The `{target}` substitution bug, which is worse than it looks

The original templates substituted `{target}` verbatim: `nikto -h {target}`.
When the target was given as a URL, the **tool server** resolved that hostname
— itself — and scanned its own loopback. That is not theoretical; it is what
happened in the first run. `nikto` printed `Unable to connect to localhost:3000`
while the actual Juice Shop container sat one DNS name away, and the step was
recorded as `success: True` with zero findings.

A silent mis-target that reports success is the worst failure mode a
security tool can have.

The fix adds a `{url}` placeholder and a `target_url()` helper: network tools get
the bare host, HTTP tools get a scheme-qualified URL. Deriving that URL
introduced its own bug on the first attempt — dropping the port from
`juice-shop:3000` produced `http://juice-shop`, silently retargeting port 80.
Fixed by preserving the authority component.

---

## The fix

**1. Classifier rules for HTTP bodies** (`finding_classifier.py`). Added
`_curl_exposure` matching exposure signatures against defensible CVSS
baselines, plus `_curl_status_body` for status-only probes:

| Evidence class | CWE | CVSS | Severity |
|---|---|---|---|
| Prometheus/OpenMetrics exposition | CWE-200 | 5.3 | medium |
| Directory listing exposed | CWE-200 | 3.7 | low |
| Challenge/inventory endpoint | CWE-200 | 3.7 | low |
| VCS metadata (`.git/config`, refs) | CWE-200 | 5.3 | medium |
| Status-only probe returned 200 | CWE-200 | 0.0 | info |

**2. Technique mappings** (`attack_orchestrator.py`):

- `T1595.002` → `nuclei -u {url} -severity low,medium,high,critical -no-color`
- `T1592.004` → `curl -s -i {url}/metrics`
- `T1087` → `curl -s -i {url}/api-docs`

**3. De-duplication.** `curl -s -i` prints `HTTP/1.1 200 OK` followed by the
body, so a per-line classifier emits both "Public HTTP 200 on probed path" and
"Metrics endpoint exposed" for the same endpoint. `_drop_status_probe` removes
the status-line finding when a body-level finding exists — one finding per
exposure, no duplicate CWE noise.

**4. Severity independent of comment lines.** A metrics dump that lacks its
`# HELP`/`# TYPE` comment lines is still telemetry disclosure, but initially
scored `info` because the severity predicate keyed off `"help "` appearing in
the matched line. Added `content-type: text/plain; version=0.0.4` as a third
metrics signature and made the predicate check the matched rule's title, so all
three variants score 5.3 medium. Verified across ten evidence classes.

---

## Measured, before and after

| Metric | Before | After |
|---|---|---|
| Executable steps | 4 of 7 | **7 of 7** |
| Steps silently skipped | 3 | **0** |
| Successful steps | 4/4 | **7/7** |
| Findings reported | 1 (INFO) | **2, incl. 1 medium** |
| Highest severity reported | info | **medium** |
| CWE-200 exposures reported | 0 | **1** |
| Wall clock | 13.8s | ~170s |

Duration went up because `nuclei` now actually scans instead of being skipped.
That cost is the point: the silent skip was cheap precisely because it wasn't
doing the work. **A fast security tool that under-reports is not efficient, it
is broken.**

---

## What did *not* change, and why to say so

- `nmap -p-` confirms exactly one listening port: `3000/tcp`. No hidden
  services.
- `sqlmap` at level/risk 1 found no injection on `/rest/products/search?q=`,
  despite that parameter being in Juice Shop's documented SQLi surface. That is
  a tuning limitation of the default maps, not a clean bill of health.
- `/api/Challenges` serving full challenge data unauthenticated is a genuine
  CWE-200 **and** inherent to a training app whose scoreboard *is* the
  challenge list. Real exposure, wrong target for remediation advice.

---

## The transferable lesson

The failure mode here was not weak scanning. It was **a reporting pipeline whose
evidence classes were narrower than its declared coverage**, compounded by
**steps that get skipped silently when unmapped**. Two safeguards follow:

1. **A skipped step is an alert, not a no-op.** If a scenario declares N
   techniques and fewer execute, the report must say so prominently — not print
   `Skipped: 3` in a box nobody reads.
2. **Test the classifier against the scenario's own declared targets.** The
   template listed "Sensitive Data Exposure" with tools `[ffuf, nuclei]`; a
   coverage check comparing declared categories against classifier rules would
   have caught this before anyone scanned.

Both would have caught the exact gap that produced a one-line INFO report on a
target leaking four ways.

---

## A note on verification discipline

This operation spanned a multi-agent merge with four separate collisions, each
of which silently reverted work that a prior "success" response had confirmed.
Three source files and one untracked document were lost and had to be rebuilt
from verification rather than memory. Two checks that agreed with broken states
are worth naming: `poetry check --lock` reported "All set!" on a lock that had
silently dropped a declared dependency, and a tool allowlist named binaries the
image did not contain while returning clean responses.

Both failures share a signature: **a confirmation signal that validates against
the wrong reference.** A lock is internally consistent whether or not it covers
the declared set; an allowlist looks like a working control whether or not the
binary exists. The reliable checks were the ones that compared against the
environment — counting marker strings, confirming binaries exist in the image,
diffing line counts. Verify against reality, not against the last success
message.

---

## Bottom line

No zero-days on Vorsyghta's sanctioned targets — there cannot be, by
construction. The measurable output of this operation is pipeline recall, and
the fixable gap was never scanning coverage. It was **report fidelity**: the
engine could not report what it could never fetch. Fix the fetch, map the
techniques, add the classifier rules, and the same tools that produced one INFO
line now produce a medium CWE-200 with evidence.

For actual zero-day work, the sanctioned target set is the wrong instrument.
You need real software under a real engagement via `engagement.py` and
`disclosure.py` — not an image whose vulnerability list is published upstream.

**Verification:** `bash -n` on the harness; `ast.parse` on both modified modules;
classifier checks across ten curl evidence classes (exposure and
404/401/innocent-HTML negatives); `target_url()` across eight inputs with ports
preserved; two complete end-to-end runs — before (4 steps, 1 finding) and after
(7/7 steps, 2 findings incl. medium CWE-200 CVSS 5.3).