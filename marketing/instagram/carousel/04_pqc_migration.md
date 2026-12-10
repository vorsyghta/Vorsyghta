# Instagram Carousel 4: "PQC Migration: The Forgotten Assets" (6 slides)
**Hook:** NOBODY_TELLS_YOU + IF_YOU_KNOW_THIS
**Dimensions:** 1080×1080 per slide

---

## Slide 1: Cover
```
┌─────────────────────────────────────────────────────────────┐
│  NOBODY TELLS YOU: SSH HOST KEYS ARE                        │
│  YOUR WEAKEST LINK IN PQC MIGRATION                         │
│                                                             │
│  Swipe to see what you're missing →                        │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 2: The Incomplete Inventory
```
┌─────────────────────────────────────────────────────────────┐
│  YOUR CRYPTO INVENTORY IS INCOMPLETE                        │
│                                                             │
│  ✅ TLS certificates          ❌ SSH host keys              │
│  ✅ X.509 certificates        ❌ IKE/IPsec                  │
│  ✅ Code signing certs        ❌ WireGuard                  │
│  ✅ Email encryption          ❌ IoT device certs           │
│  ✅ VPN certificates          ❌ Internal CA roots          │
│                                                             │
│  You inventoried TLS certs. You planned Kyber-768.         │
│  Meanwhile: 200+ servers with `ssh-rsa` host keys.         │
│                                                             │
│  Swipe →                                                   │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 3: The Harvest Now Risk
```
┌─────────────────────────────────────────────────────────────┐
│  HARVEST NOW, DECRYPT LATER =                               │
│  ALL HISTORICAL SSH SESSIONS READABLE                       │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │  🚨 200+ servers with `ssh-rsa` (SHA-1 signatures) │   │
│  │  🚨 Harvest now → decrypt later                     │   │
│  │  🚨 = ALL historical SSH sessions readable         │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  Your certs issued in 2024 expire in 2027.                 │
│  If CRQC exists in 2029, they're readable RETROACTIVELY.   │
│                                                             │
│  Don't forget SSH.                                         │
│                                                             │
│  Swipe →                                                   │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 4: Shor/Grover Risk Scoring
```
┌─────────────────────────────────────────────────────────────┐
│  SHOR/GROVER RISK SCORING PER ASSET                         │
│                                                             │
│  `vorsyghta quantum inventory --target 10.0.0.0/8 --include-ssh` │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │  ASSET          │ ALGO      │ RISK   │ TIMELINE     │   │
│  ├────────────────┼───────────┼────────┼──────────────┤   │
│  │ TLS Certs       │ RSA-2048  │ HIGH   │ 2028-2030    │   │
│  │ SSH Host Keys   │ ssh-rsa   │ CRITICAL │ 2026-2028  │   │
│  │ IKE/IPsec       │ DH-2048   │ HIGH   │ 2028-2030    │   │
│  │ WireGuard       │ Curve25519│ MEDIUM │ 2030-2033    │   │
│  │ IoT Certs       │ ECDSA-P256│ HIGH   │ 2028-2030    │   │
│  │ Internal CA     │ RSA-4096  │ MEDIUM │ 2030-2033    │   │
│  └────────────────┴───────────┴────────┴──────────────┘   │
│                                                             │
│  Swipe →                                                   │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 5: NIST PQC Migration Planner
```
┌─────────────────────────────────────────────────────────────┐
│  NIST PQC MIGRATION PLANNER                                 │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │  ALGORITHM           │ USE CASE        │ STATUS      │   │
│  ├────────────────────┼─────────────────┼─────────────┤   │
│  │ Kyber-768            │ KEM (TLS/SSH)   │ ✅ Ready    │   │
│  │ Dilithium3           │ Signatures      │ ✅ Ready    │   │
│  │ Falcon-512           │ Signatures      │ ✅ Ready    │   │
│  │ SPHINCS+-SHA256-128f │ Hash-based Sig  │ ✅ Ready    │   │
│  └────────────────────┴─────────────────┴─────────────┘   │
│                                                             │
│  🔄 Hybrid PQ/TLS Validation                               │
│    • Classical + PQ simultaneously                         │
│    • Zero-downtime migration                               │
│    • Y2Q timeline model                                    │
│                                                             │
│  Swipe →                                                   │
└─────────────────────────────────────────────────────────────┘
```

---

## Slide 6: CTA
```
┌─────────────────────────────────────────────────────────────┐
│  YOUR CERTS ISSUED 2024 EXPIRE 2027.                        │
│ CRQC IN 2029 = RETROACTIVE DECRYPT.                         │
│                                                             │
│  START INVENTORY NOW.                                       │
│                                                             │
│  `vorsyghta quantum inventory --target 10.0.0.0/8 --include-ssh` │
│                                                             │
│  pip install vorsyghta                                      │
│  github.com/QuantumindSSI/Vorsyghta                         │
│                                                             │
│  #PostQuantum #PQC #SSH #Cryptography #QuantumReady #Vorsyghta │
└─────────────────────────────────────────────────────────────┘
```

---

## Carousel Settings
- **Format:** 6 slides, 1080×1080 each
- **Cover:** Slide 1
- **CTA:** Slide 6
- **Hashtags:** #PostQuantum #PQC #SSH #Cryptography #QuantumReady #Vorsyghta #Kyber #Dilithium #Migration #Y2Q