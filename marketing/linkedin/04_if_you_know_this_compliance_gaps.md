# LinkedIn Post 4: IF_YOU_KNOW_THIS (9.6x Reach)
**Format:** `If You [Situation], [Know This]`
**Mechanism:** Specificity + Contradiction + Withheld Payload
**Character Count:** ~1,200
**Hashtags:** #Compliance #SOC2 #DetectionEngineering #PurpleTeam #Vorsyghta

---

## Post Content

**If You Own Compliance Evidence, Your Detection Coverage Has Gaps in T1505**

The auditor asks for persistence detection. You show them the CrowdStrike dashboard.
They ask: "But what about scheduled tasks? WMI? Registry run keys?"
You: "Uh... we have a Sigma rule for that somewhere."

**Here's what nobody tells you:** 70% of detection rules have no MITRE mapping. Your "coverage" is a spreadsheet, not a guarantee.

Vorsyghta's Purple Team correlates every Red Team TTP against your actual SIEM alerts. The AAR shows you exactly which techniques are detected, which are missed, and the prioritized remediation to close the gap.

**Before the next audit:** Run `vorsyghta exercise run --scenario supply_chain_compromise --teams all`

One command. Eight teams. One typed event bus. Measurable evidence.

#Compliance #SOC2 #DetectionEngineering #PurpleTeam #Vorsyghta

---

## Visual Suggestion
Two-panel insight card:
- **Left:** Auditor with clipboard → "Show me T1505.003 coverage"
- **Right:** You sweating → "We have... a spreadsheet?"
- **Bottom banner:** "70% of rules have no MITRE mapping. Your coverage is a spreadsheet, not a guarantee."
- **CTA button style:** `vorsyghta exercise run --scenario supply_chain_compromise --teams all`

---

## Engagement Strategy
- **Poll:** "What % of your Sigma rules have MITRE technique_id tags? 📊 0-25% / 📈 26-50% / 🎯 51-75% / ✅ 76%+"
- **Comment:** "Tag your detection engineering lead"
- **Save:** "Save for your next audit prep"