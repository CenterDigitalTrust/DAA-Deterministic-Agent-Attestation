# Security & Threat Model

This document defines the threat model, verified defenses, and explicit limitations of **DAA: Deterministic Agent Attestation** (`machine-transaction-passport/v1`, hardened format).

---

## 1. Verified Cryptographic Defenses (In-Scope)

| Attack Vector | Adversary Goal | DAA Mechanism | Verifier Check |
|---|---|---|---|
| **Post-Issuance Tampering** | Modify action metadata, hashes, or anchor after export | Canonical JSON SHA-256 + `daa:v1:passport:` Ed25519 signature | `passportSignature` |
| **Cross-Domain Signature Replay** | Reuse a manifest signature as a passport or checkpoint signature | Distinct ASCII domain prefixes (`daa:v1:manifest:`, `daa:v1:passport:`, `daa:v1:checkpoint:`) + distinct keys | `distinctKeys`, `passportSignature`, `manifestSignature` |
| **Single-Key Collusion / Weak Separation** | Sign both manifest and passport with the same keypair | Verifier requires `signer !== notary` (and `log` distinct from both) | `distinctKeys` |
| **Self-Signed Key Substitution** | Embed an attacker-controlled key in the JSON and re-sign | Out-of-band pinned PEM keys (`--signer`, `--notary`, `--log`) | `pinnedKeyMatch` |
| **Merkle Second-Preimage Attack** | Present an internal Merkle node as a leaf digest | RFC 6962-style byte prefixes (`0x00` for leaves, `0x01` for internal nodes) | `merkleProof` |
| **Unsigned / Fabricated Anchor Claims** | Claim `anchor.status = "anchored"` with a made-up `logId` | Signed `anchor.checkpoint` verified against pinned log key + `rootHash === merkleRoot` | `anchorConsistent`, `anchorVerified` |
| **Low-Entropy Preimage / Dictionary Attack** | Guess short prompts or boolean outputs from `contentSha256` | 32-byte private CSPRNG salt (`SHA-256(salt \|\| content)`), salt never exported | Construction invariant (`hashContentSalted`) |
| **Nested Field Leakage (Zero-Disclosure Bypass)** | Sneak confidential fields such as `action.prompt` or `manifest.email` into export | Strict nested key allowlists (`additionalProperties: false`) on every object | `structureValid` |

---

## 2. Explicit Limitations & Out-of-Scope Threats

DAA is a compact cryptographic attestation and offline verification layer; it does **not** solve the following problems on its own:

1. **No Log Completeness or Consistency Proofs Yet:**
   An inclusion proof verifies that a specific manifest hash appears in a signed checkpoint root. It does **not** prove that the transparency log is append-only across checkpoints, does **not** prevent a malicious log from showing split views (equivocation) to different auditors, and does **not** detect actions omitted before attestation. Consistency proofs and multi-witness cosigning are not yet implemented.
2. **Self-Asserted `action.createdAt`:**
   The `action.createdAt` field is asserted by the signer itself and can be backdated or forward-dated by a compromised signer. Only a verified `anchor.checkpoint.timestamp` reflects an external transparency log's recorded time.
3. **Key Compromise:**
   Compromise of an active signer, notary, or log signing key enables forgery under that role until the compromised key is removed from the auditor's pinned key store.
4. **Semantic Alignment of Agent Actions:**
   DAA verifies cryptographic integrity and provenance of attested digests; it does not evaluate whether an AI agent's underlying decision was safe or aligned.

---

## 3. Responsible Disclosure

Please report cryptographic or implementation vulnerabilities privately to **NGO "Center for Digital Trust"** via the repository security advisory channel before public disclosure.
