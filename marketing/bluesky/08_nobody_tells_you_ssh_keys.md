# Bluesky Post 8: NOBODY_TELLS_YOU (8.7x Reach)
**Format:** `Nobody Tells You [Hidden Fact]`
**Character Count:** ~300
**Hashtags:** #PostQuantum #PQC #SSH #Cryptography #Vorsyghta

---

## Post

**Nobody tells you: Your RSA-2048 SSH host keys are the weakest link in your PQC migration.**

You inventory TLS certs. You plan Kyber-768 migration.
Meanwhile: 200+ servers with `ssh-rsa` host keys (SHA-1 signatures).
Harvest now, decrypt later = *all historical SSH sessions readable*.

Vorsyghta quantum module inventories: TLS certs, SSH keys, IKE/IPsec, WireGuard, IoT certs, internal CA roots.
Shor/Grover risk scoring per asset. Migration planner with hybrid PQ/TLS validation.

`vorsyghta quantum inventory --target 10.0.0.0/8 --include-ssh`

Don't forget SSH.

#PostQuantum #PQC #SSH #Cryptography #Vorsyghta

---

## Visual Suggestion
Warning card:
```
🚨 YOU INVENTORIED TLS CERTS ✓
🚨 YOU PLANNED KYBER-768 ✓
🚨 YOU FORGOT SSH HOST KEYS ❌

200+ servers with ssh-rsa (SHA-1)
Harvest now → decrypt later = ALL SSH sessions readable

vorsyghta quantum inventory --target 10.0.0.0/8 --include-ssh
```

---

## Engagement
- **Reply:** "How many SSH host keys in your environment?"
- **Poll:** "Have you inventoried SSH keys for PQC? Yes / No / What's SSH?"