# Security & Threat Model

This document defines the security guarantees and explicit boundaries of **DAA: Deterministic Agent Attestation** (`machine-transaction-passport/v1`).

---

## 1. Security Guarantees (In-Scope)

When verified offline using `verifier/verify-passport.mjs` against an out-of-band **pinned Ed25519 public key**, a `VALID` verdict guarantees:

1. **Post-Issuance Tamper Resistance (SHA-256 + Ed25519):**
   Any single-bit modification to the attested action metadata, content digest (`contentSha256`), manifest digest (`manifestHashSha256`), Merkle root, Merkle proof, or anchor record invalidates `passportSignature` or `manifest.ed25519Signature`.
2. **Protection Against Self-Signed Key Substitution:**
   The verifier **never** trusts an embedded `publicKeyHex` on its own. Both `notary.publicKeyHex` and `manifest.signer.publicKeyHex` must match a caller-supplied pinned public key (`test-public-key.pem` in the offline example, or an auditor's pinned key registry in production).
3. **Deterministic Batch Membership (Sorted-Pair SHA-256 Merkle Proof):**
   The `merkleProof` deterministically proves that `manifest.manifestHashSha256` was included in the batch summarized by `merkleRoot`, preventing selective deletion or silent log rewriting after batch closure.
4. **Canonical Serialization Determinism:**
   Recursive lexicographical key sorting and rejection of non-finite numbers eliminate JSON formatting ambiguity and signature malleability across platforms.
5. **Zero-Disclosure Proof Export (Confidentiality by Construction):**
   Exported passports omit raw prompts, tool outputs, internal file/storage URIs, and user/client identifiers. Third-party safety auditors can verify integrity and inclusion without gaining access to sensitive operational data.

---

## 2. Out-of-Scope Threats

DAA is a cryptographic attestation layer, not a complete containment sandbox. The following threats lie outside the verifier's perimeter and require complementary safeguards:

- **Signing Key Compromise:** If an attacker steals the issuer's or runtime's Ed25519 signing key before revocation, they can forge valid passports until the key is revoked in the auditor's pinned key registry. Mitigation: hardware-backed key storage (HSM/KMS) and short key-rotation windows.
- **Pre-Attestation Equivocation / Omission:** If a compromised agent runtime suppresses an action before recording a manifest, the verifier cannot detect an unrecorded event without an external transparency log or hardware execution boundary.
- **Semantic Correctness of Agent Behavior:** DAA proves *that* a specific canonical action hash was recorded and signed by a trusted key at a point in time; it does not evaluate whether the underlying model decision was aligned or truthful.
- **Network Availability of External Transparency Logs:** Offline verification checks internal anchor consistency (`anchor.status` vs `anchor.logId`) without making network calls; online inclusion checks against an external transparency log are optional and separate.

---

## 3. Reporting Vulnerabilities

Please report cryptographic or specification vulnerabilities responsibly to **NGO "Center for Digital Trust"** via the repository security advisory channel without publishing exploit details prior to a coordinated fix.
