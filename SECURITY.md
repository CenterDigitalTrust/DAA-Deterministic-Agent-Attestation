# Security & Threat Model

This document defines the threat model, verified defenses, and explicit limitations of **DAA: Deterministic Agent Attestation** (`machine-transaction-passport/v1`, hardened format).

---

## 1. Verified Cryptographic Defenses (In-Scope)

| Attack Vector | Adversary Goal | DAA Mechanism | Verifier Check |
|---|---|---|---|
| **Post-Issuance Tampering** | Modify action metadata, hashes, or anchor after export | Canonical JSON SHA-256 + `daa:v1:passport:` Ed25519 signature | `passportSignature` |
| **Compromised Notary Action/Content Mutation** | Notary alters `action.capabilityId`, `action.status`, `action.createdAt`, or `manifest.contentSha256` and re-signs outer passport | Runtime binds all 7 action/manifest fields into `manifest.manifestHashSha256` signed by `signerKey`; verifier recomputes hash offline | `manifestHashMatch`, `manifestSignature` |
| **Cross-Domain Signature Replay** | Reuse a manifest signature as a passport or checkpoint signature | Distinct ASCII domain prefixes (`daa:v1:manifest:`, `daa:v1:passport:`, `daa:v1:checkpoint:`) + distinct keys | `distinctKeys`, `passportSignature`, `manifestSignature` |
| **Single-Key Collusion / Weak Separation** | Sign both manifest and passport with the same keypair | Verifier requires `signer !== notary` (and `log` distinct from both) | `distinctKeys` |
| **Self-Signed Key Substitution** | Embed an attacker-controlled key in the JSON and re-sign | Out-of-band pinned PEM keys (`--signer`, `--notary`, `--log`) | `pinnedKeyMatch` |
| **Merkle Second-Preimage & Position/Tree-Size Forgery** | Confuse internal nodes with leaves, reorder siblings, or spoof `leafIndex` / `treeSize` | RFC 6962 / RFC 9162 ordered hashing (`0x00` leaf, `0x01 \|\| left \|\| right`), `0 <= leafIndex < treeSize`, and `anchor.checkpoint.treeSize === passport.treeSize` | `merkleProof`, `anchorConsistent` |
| **Unsigned / Fabricated Anchor Claims** | Claim `anchor.status = "anchored"` with a made-up `logId` | Signed `anchor.checkpoint` verified against pinned log key + matching `rootHash` and `treeSize` | `anchorConsistent`, `anchorVerified` |
| **Anchor Downgrade by Compromised Notary** | Strip `anchor.status` from `"anchored"` to `"simulated"` (`checkpoint: null`) and re-sign passport so exit-code-only scripts accept it | Fail-closed default policy (`requireAnchor: true` / `--require-anchor`) returns `INVALID` (exit `1`) unless `--allow-unanchored` is explicitly passed | `anchorRequiredSatisfied` |
| **Low-Entropy Preimage / Dictionary Attack** | Guess short prompts or boolean outputs from `contentSha256` | 32-byte private CSPRNG salt (`SHA-256(salt \|\| content)`), salt never exported | Construction invariant (`hashContentSalted`) |
| **Nested Field Leakage (Zero-Disclosure Bypass)** | Sneak confidential fields such as `action.prompt` or `manifest.email` into export | Strict nested key allowlists (`additionalProperties: false`) on every object | `structureValid` |

---

## 2. Explicit Limitations & Out-of-Scope Threats

DAA is a compact, thoroughly tested cryptographic attestation prototype — **not** a formally verified or externally audited production security system. It does **not** solve the following problems on its own:

1. **No Log Completeness or Consistency Proofs Yet:**
   An RFC 6962 / RFC 9162 inclusion proof verifies that a specific `manifestHashSha256` sits at `leafIndex` in a signed checkpoint of size `treeSize` with root `rootHash`. It does **not** prove that the transparency log is append-only across sequential checkpoints, does **not** prevent a malicious log from showing split views (equivocation) to different auditors, and does **not** detect actions omitted before attestation. Consistency proofs and multi-witness cosigning are not yet implemented.
2. **Self-Asserted `action.createdAt` and Runtime-Assigned `action.status`:**
   Both `action.createdAt` and `action.status` are asserted by the runtime signer and bound into `manifest.manifestHashSha256`. A compromised runtime can backdate/forward-date `action.createdAt` or choose an inaccurate `action.status`. Only a verified `anchor.checkpoint.timestamp` reflects an external transparency log's recorded time.
3. **Notary-Owned `issuer` Field:**
   The top-level `issuer` URI identifies the passport-issuing notary service (controller of `notary`) and is signed only under `passportSignature`, **not** inside the runtime's `manifest.manifestHashSha256`. A notary can therefore change `issuer` and re-sign a valid passport; auditors that rely on `issuer` for routing or policy enforcement must explicitly pin and check `passport.issuer` alongside the notary's public key.
4. **Key Compromise & Absence of External Audit:**
   Compromise of an active signer, notary, or log signing key enables forgery under that role until the compromised key is removed from the auditor's pinned key store. No independent third-party cryptographic audit has been completed yet.
5. **Semantic Alignment of Agent Actions:**
   DAA verifies cryptographic integrity and provenance of attested digests; it does not evaluate whether an AI agent's underlying decision was safe or aligned.

---

## 3. Responsible Disclosure

Please report cryptographic or implementation vulnerabilities privately to **NGO "Center for Digital Trust"** via the repository security advisory channel before public disclosure.
