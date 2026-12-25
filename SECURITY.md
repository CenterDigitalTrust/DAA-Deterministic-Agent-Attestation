# Security & Threat Model

This document defines the formal threat model, cryptographic guarantees, and explicit perimeter boundaries of **DAA: Deterministic Agent Attestation** (`machine-transaction-passport/v1`).

---

## 1. Threat Matrix (In-Scope Defenses)

| Attack Vector | Adversary Goal | DAA Cryptographic Defense | Verification Check |
|---|---|---|---|
| **Post-Hoc Log Tampering** | Alter action status, timestamp, capability, or content digest after execution | Canonical JSON SHA-256 + outer Ed25519 `passportSignature` | `passportSignature === true` |
| **Manifest Forgery** | Fabricate an execution manifest hash without runtime authorization | Inner Ed25519 `manifest.ed25519Signature` over `manifestHashSha256` | `manifestSignature === true` |
| **Self-Signed Key Substitution** | Re-sign a forged passport using an attacker-controlled Ed25519 key embedded in JSON | Out-of-band pinned public key comparison (`pinned-public-key.pem`) | `pinnedKeyMatch === true` |
| **Selective Omission / Batch Rewriting** | Claim a manifest belonged to an anchored batch without inclusion | Sorted-pair SHA-256 Merkle inclusion proof (`<= 64` levels) | `merkleProof === true` |
| **Simulated Anchor Spoofing** | Present a dry-run or unanchored record as an anchored log entry | Strict `anchor.status` vs `anchor.logId` consistency rule | `anchorConsistent === true` |
| **JSON Serialization Malleability** | Exploit key reordering, whitespace, or `-0` / `NaN` ambiguity | Strict recursive `Canon()` serialization + schema validation | `structureValid === true` |
| **Confidential Data Exfiltration via Audit** | Extract prompts, payloads, storage URIs, or PII from exported proofs | **Zero-Disclosure Proof Export** (commitments & proofs only) | Schema `additionalProperties: false` |

---

## 2. Out-of-Scope Threats (Explicit Boundaries)

DAA is a deterministic cryptographic attestation layer, not a full execution sandbox. The following risks require complementary operational controls:

1. **Signing Key Compromise:** If an adversary exfiltrates an active Ed25519 signing key before revocation, forged passports signed by that key remain valid until the key is removed from the auditor's pinned key registry. *Mitigation:* HSM/KMS key custody and short key-rotation intervals.
2. **Pre-Attestation Omission (Runtime Compromise):** If a compromised runtime never submits an action to the attestation layer, offline verification of other passports cannot detect the unrecorded event without an external transparency log or hardware execution boundary.
3. **Semantic Alignment of Agent Decisions:** DAA cryptographically proves *what* canonical action digest was attested and *when* it was batched — it does not judge whether an underlying AI decision was benign or aligned.
4. **Online Availability of External Transparency Logs:** `verifier/verify-passport.mjs` operates 100% offline with zero network calls; checking `merkleRoot` against an external transparency log requires a separate online query.

---

## 3. Responsible Disclosure

Please report cryptographic or specification vulnerabilities to **NGO "Center for Digital Trust"** via the repository's private security advisory mechanism prior to public disclosure.
