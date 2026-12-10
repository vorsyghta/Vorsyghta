# Threads Post 9: HOW_TO_GET_RESULT (8.5x Reach)
**Format:** `How To [Get the Result]`
**Character Count:** ~500
**Hashtags:** #DetectionEngineering #Sigma #PurpleTeam #Automation #Vorsyghta

---

## Post

**How to go from "we have detection gaps" to "here's the prioritized Sigma rule" in 14 minutes:**

1. `vorsyghta exercise run --scenario supply_chain.yaml --teams all`
2. Red executes T1195.002 → T1072 → T1505.003
3. Blue (your Splunk) generates alerts
4. Purple correlates: "Red ran X, Blue missed Y"
5. Auto-generates Sigma with exact command as test case
6. AAR prioritizes: "Fix T1505.003 first — highest risk, easiest detection"

You don't write rules. The platform writes them from *your* traffic.

#DetectionEngineering #Sigma #PurpleTeam #Automation #Vorsyghta

---

## Visual Suggestion
Flow diagram:
```
14 MINUTES → GAP TO SIGMA

1. vorsyghta exercise run --scenario supply_chain.yaml --teams all
2. Red: T1195.002 → T1072 → T1505.003
3. Blue: Your Splunk alerts
4. Purple: "Red ran X, Blue missed Y"
5. Auto-Sigma: technique_id + test_command + FP_estimate
6. AAR: "Fix T1505.003 first — highest risk, easiest detection"
```

---

## Engagement
- **Challenge:** "Time your current gap-to-rule process. Reply with minutes."
- **Reply:** "Tag your detection lead"