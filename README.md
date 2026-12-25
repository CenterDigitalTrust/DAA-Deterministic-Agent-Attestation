# DAA: Deterministic Agent Attestation

[![DAA Verification & Red-Team CI](https://github.com/CenterDigitalTrust/DAA-Deterministic-Agent-Attestation/actions/workflows/ci.yml/badge.svg)](https://github.com/CenterDigitalTrust/DAA-Deterministic-Agent-Attestation/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Runtime](https://img.shields.io/badge/Node.js-18_%7C_20_%7C_22-brightgreen.svg)](verifier/verify-passport.mjs)
[![Dependencies](https://img.shields.io/badge/Dependencies-0_(stdlib_only)-success.svg)](verifier/verify-passport.mjs)
[![Oversight](https://img.shields.io/badge/AI_Safety-Zero--LLM_Deterministic_Oversight-8a2be2.svg)](spec/ARCHITECTURE.md)
[![Privacy](https://img.shields.io/badge/Export-Zero--Disclosure_Proof-0ea5e9.svg)](spec/passport-v1.schema.json)

> **Tamper-evident, zero-LLM cryptographic attestation and offline verifier for autonomous AI agent oversight.**  
> Maintained by **NGO "Center for Digital Trust"** under the Apache-2.0 License.

> **Breaking Change Notice:** This hardened passport format is **not backwards-compatible** with the initial v1 draft. It introduces runtime-bound `manifestHashSha256` recomputation over action + manifest fields, domain-separated signatures (`daa:v1:manifest:`, `daa:v1:passport:`, `daa:v1:checkpoint:`), distinct pinned Ed25519 keys for signer, notary, and transparency log, RFC 6962 / RFC 9162 ordered Merkle inclusion proofs (`leafIndex`, `treeSize`, `0x00` leaf / `0x01` left||right node without pair sorting or `position`), signed `anchor.checkpoint` objects, strict nested `additionalProperties: false` enforcement, and 32-byte privately salted content commitments.

---

## 1. Motivation: Deterministic Oversight Without LLM Judges

Autonomous AI agents invoke tools, modify files, retrieve external data, and delegate subtasks at machine speed. Auditing those logs with another language model introduces stochastic verdicts, prompt-injection exposure when untrusted logs enter the judge context, and privacy leakage when raw payloads must be shared for review.

**DAA (Deterministic Agent Attestation)** defines a minimal, zero-LLM cryptographic artifact (`machine-transaction-passport/v1`) and a zero-dependency Node.js offline verifier (`verifier/verify-passport.mjs`):

| Dimension | LLM-as-a-Judge Auditing | DAA (`machine-transaction-passport/v1`) |
|---|---|---|
| **Verification Behavior** | Stochastic (sensitive to prompt, sampling, model drift) | **Deterministic boolean evaluation** $\mathcal{V} \in \{0, 1\}$ |
| **Prompt-Injection Surface** | Untrusted log contents enter model context | **None in verifier** (no LLM in attestation or verification) |
| **Post-Issuance & Notary Tampering** | Heuristic detection | **Single-bit sensitivity** via runtime-bound `manifestHashSha256` + 3 distinct Ed25519 keys |
| **Confidentiality of Audited Data** | Often requires exposing raw logs to auditor/API | **Zero-Disclosure Proof Export** (salted hashes and proofs only) |
| **Offline Auditability** | Requires model inference/API access | **Air-gapped CLI** (`node:crypto` stdlib only, 0 npm deps) |

### Explicit Scope Limits (Read Before Evaluating)
- **Research Prototype Status:** DAA is a thoroughly tested cryptographic prototype, **not** a formally verified or externally audited production system. Consistency proofs are not yet implemented, and no independent third-party cryptographic audit has been completed yet.
- **Inclusion proofs do not prove log completeness:** A valid RFC 6962 / RFC 9162 `merkleProof` paired with a signed `anchor.checkpoint` verifies that a manifest hash occupies `leafIndex` in a tree of `treeSize` with `rootHash`. It does **not** guarantee that a compromised runtime logged every action it executed, nor does it detect split-view equivocation on its own. **Append-only consistency proofs are not yet implemented.**
- **`action.createdAt` and `action.status` are runtime-asserted; `issuer` is notary-asserted:** `action.createdAt` and `action.status` are set by the runtime and bound into `manifest.manifestHashSha256` (independent temporal attestation relies on `anchor.checkpoint.timestamp`). Top-level `issuer` identifies the passport-issuing notary service (signed under `passportSignature`, not bound by the runtime).
- **Fail-closed anchor policy:** By default (`--require-anchor`), the verifier returns `INVALID` (exit `1`) unless a signed checkpoint is cryptographically verified (`anchorVerified: true`). Accepting unanchored passports (`simulated` / `pending` / `failed`) requires an explicit `--allow-unanchored` flag (`{ requireAnchor: false }`).

---

## 2. Architecture: Zero-Disclosure Proof Export & 3-Key Separation

DAA separates duties across **three distinct pinned Ed25519 keys** (`signer !== notary !== log`) and enforces a hard export boundary so raw payloads, 32-byte content salts, storage URIs, and personal metadata never leave the private runtime.

```mermaid
flowchart LR
    subgraph RT["Private Agent Runtime - Confidential Boundary"]
        A["Autonomous AI Agent Tool Call"] --> B["Raw Payload and 32-byte Random Salt - Never Exported"]
        B --> C["Salted contentSha256 and Runtime-Bound manifestHashSha256"]
        C --> D["Runtime Signer Key: daa:v1:manifest signature"]
    end

    subgraph ATT["Deterministic Attestation and RFC 9162 Anchoring"]
        D --> E["RFC 6962/9162 Ordered Merkle Tree: leafIndex and treeSize"]
        E --> F["Transparency Log Key: signed daa:v1:checkpoint"]
        F --> G["Notary Key: signed daa:v1:passport over canonical claims"]
    end

    subgraph PUB["Zero-Disclosure Export and Offline Audit"]
        G --> H["machine-transaction-passport/v1 - Hashes and Proofs Only"]
        K["Out-of-Band Pinned PEM Keys: signer, notary, log"] --> V
        H --> V["Offline Verifier CLI: verify-passport.mjs"]
        V --> R{"Deterministic Verdict: VALID or INVALID"}
    end
```

---

## 3. Formal Cryptographic Summary

Let $\mathrm{Canon}(\cdot)$ denote recursive lexicographical JSON canonicalization (normalizing `-0` to `0`, rejecting non-finite numbers), and $H(\cdot) = \mathrm{SHA256}(\cdot)$.

### 3.1. Salted Content Commitment & Runtime-Bound Manifest Hash
Inside the private runtime, a fresh 32-byte CSPRNG salt $r \in \{0,1\}^{256}$ protects low-entropy payloads against dictionary preimage attacks:

$$h_{\text{content}} = H(r \,\|\, m_{\text{raw}})$$

The runtime then binds `manifest.id`, `manifest.contentSha256`, and all five `action` fields (`id`, `capabilityId`, `executionMode`, `createdAt`, `status` — where `action.status` is assigned by the runtime at capture time) into `manifest.manifestHashSha256`:

$$h_{\text{manifest}} = H\!\left(\mathrm{Canon}\!\left(\{\texttt{action}: \{id, capabilityId, executionMode, createdAt, status\},\; \texttt{manifest}: \{id, contentSha256\}\}\right)\right)$$

Offline verifiers recompute $h_{\text{manifest}}$ directly from the passport fields and return `INVALID` on any mismatch, preventing a compromised notary from modifying `capabilityId`, `contentSha256`, or any action attribute and re-signing the outer passport.

### 3.2. Domain-Separated 3-Key Signatures
Three distinct Ed25519 keys ($pk_{\text{signer}} \neq pk_{\text{notary}} \neq pk_{\text{log}}$) sign strictly separated domains:

$$\sigma_{\text{manifest}} = \mathrm{Sign}_{\text{Ed25519}}\!\left(sk_{\text{signer}},\; \texttt{"daa:v1:manifest:"} \,\|\, h_{\text{manifest}}\right)$$

$$\sigma_{\text{checkpoint}} = \mathrm{Sign}_{\text{Ed25519}}\!\left(sk_{\text{log}},\; \texttt{"daa:v1:checkpoint:"} \,\|\, H(\mathrm{Canon}(\mathcal{K}))\right)$$

$$\sigma_{\text{passport}} = \mathrm{Sign}_{\text{Ed25519}}\!\left(sk_{\text{notary}},\; \texttt{"daa:v1:passport:"} \,\|\, H(\mathrm{Canon}(\mathcal{C}))\right)$$

### 3.3. RFC 6962 / RFC 9162 Ordered Merkle Tree (`leafIndex`, `treeSize`)
Leaves and internal nodes use distinct single-byte prefixes with strict left/right child order (no pair sorting, no `position` field in proof entries):

$$L_i = H(\texttt{0x00} \,\|\, \mathrm{bytes}(h_{\text{manifest}, i})), \qquad N(\ell, r) = H(\texttt{0x01} \,\|\, \ell \,\|\, r)$$

For $n = \texttt{treeSize} > 1$, let $k$ be the largest power of two strictly less than $n$. The Merkle Tree Hash splits recursively as $\mathrm{MTH}(D_{0:n}) = N(\mathrm{MTH}(D_{0:k}), \mathrm{MTH}(D_{k:n}))$, and the verifier executes **RFC 9162 Section 2.1.3.2** using `leafIndex` and `treeSize` (verifying `0 <= leafIndex < treeSize` and `anchor.checkpoint.treeSize === treeSize` when anchored).

```mermaid
flowchart TD
    L0["Leaf 0: SHA-256 of 0x00 and manifestHash 0"] --> N01["Node 01: SHA-256 of 0x01, Left Leaf 0, Right Leaf 1"]
    L1["Leaf 1: Target Action - leafIndex 1"] --> N01
    N01 --> ROOT["merkleRoot: SHA-256 of 0x01, Left Node 01, Right Leaf 2"]
    L2["Leaf 2: Sibling Subtree - right step"] --> ROOT
    ROOT --> CP["Signed Checkpoint: logId, treeSize 3, rootHash, timestamp"]
```

---

## 4. Relationship to Existing Standards (Sigstore/Rekor, in-toto, IETF SCITT)

DAA is intentionally scoped as a lightweight, zero-dependency JSON attestation profile for AI-agent oversight rather than a replacement for mature software supply-chain ecosystems:

| Standard | Encoding & Signing Envelope | Transparency & Anchoring | Where DAA Differs / Aligns |
|---|---|---|---|
| **Sigstore / Rekor** *(OpenSSF)* | Sigstore Bundle + Fulcio ephemeral X.509 certs + TUF trust roots | Signed Checkpoints (STH), witness cosigning, **RFC 6962/9162 inclusion + consistency proofs** (Rekor v2 tiles / `rekor-monitor`) | DAA aligns on signed checkpoints and RFC 6962/9162 ordered inclusion proofs (`leafIndex`, `treeSize`), but uses static pinned Ed25519 keys with 0 dependencies and **does not yet implement consistency proofs** or TUF/witness distribution. |
| **in-toto Attestation Framework** *(CNCF, ITE-5 / ITE-6)* | **DSSE** envelope (PAE encoding avoids JSON canonicalization) wrapping Statement v1 (`subject`, `predicateType`, `predicate`) | Delegated to external logs (e.g., Rekor) | in-toto excels at general software build/SBOM predicates (`SLSA`, `SPDX`). DAA enforces strict closed schemas (`additionalProperties: false`) and privately salted commitments specifically for Zero-Disclosure agent runtime export. |
| **IETF SCITT** *(RFC 9943, RFC 9942, RFC 10103)* | Binary **CBOR / COSE** signed statements | Transparency Service issuing offline **COSE Receipts** over Verifiable Data Structures (CCF, MMR) via SCRAPI REST APIs | SCITT defines full enterprise/supply-chain binary receipts and registration APIs. DAA provides a human-inspectable JSON/Node.js-stdlib profile with minimal audit surface for AI-safety prototyping; future interoperability via COSE/SCITT receipts is on the roadmap. |

---

## 5. Offline Quickstart (Node.js 18, 20, 22 — 0 Dependencies)

### 1. Verify the valid reference passport (`VALID`, `anchorVerified: true`, exit `0`)
`--require-anchor` is enforced by default (pass `--allow-unanchored` only when intentionally verifying non-anchored passports).
```bash
node verifier/verify-passport.mjs examples/valid-passport.json \
  --signer examples/test-signer-public.pem \
  --notary examples/test-notary-public.pem \
  --log examples/test-log-public.pem
```

### 2. Verify that an anchored passport without a pinned log key fails (`INVALID`, exit `1`)
```bash
node verifier/verify-passport.mjs examples/valid-passport.json \
  --signer examples/test-signer-public.pem \
  --notary examples/test-notary-public.pem
```

### 3. Detect a 1-byte tamper (`INVALID`, exit `1`)
```bash
node verifier/verify-passport.mjs examples/tampered-passport.json \
  --signer examples/test-signer-public.pem \
  --notary examples/test-notary-public.pem \
  --log examples/test-log-public.pem
```

### 4. Run the Red-Team & Specification Test Suite (`node:test`)
```bash
node --test tests/red-team.test.mjs
```

### 5. Run the Offline MCP Flight-Recorder Demo (with demonstration checkpoint)
```bash
node examples/mcp-flight-recorder-demo.mjs
```

### 6. Regenerate Examples & Cross-Language Test Vectors (ephemeral in-memory keys)
```bash
node verifier/generate-passport.mjs --regenerate
```

---

## 6. Measured Performance Benchmark (3-Key Hardened Verifier)

```bash
node verifier/benchmark.mjs 1000
```

Measured locally on **Intel(R) Core(TM) i5-2520M CPU @ 2.50GHz** (4 logical cores, `win32 x64`, `Node.js v24.16.0`, 1,000 iterations, single thread, 0 GPU, 0 LLM calls, 0 external dependencies):

| Operation | Avg Latency | p95 Latency | Throughput |
|---|---:|---:|---:|
| **3-Key Attestation Issuance** (32-byte salted SHA-256 + runtime manifest hash + 3x Ed25519 + RFC 9162 root) | **0.450 ms** | — | **~2,221 passports/sec** |
| **3-Key Offline Verification** (strict nested schema + manifest hash recomputation + 3x Ed25519 + RFC 9162 Merkle + checkpoint) | **1.959 ms** | **3.570 ms** | **~511 passports/sec** |

---

## 7. Repository Structure

```text
DAA-Deterministic-Agent-Attestation/
├── .github/workflows/
│   └── ci.yml                       # Automated CI across Node.js 18, 20, and 22
├── CITATION.cff                     # Academic citation metadata (BibTeX/APA)
├── CONTRIBUTING.md                  # Contribution guidelines and zero-dependency invariants
├── LICENSE                          # Apache-2.0 (NGO "Center for Digital Trust")
├── README.md                        # Overview, formal summary, standards comparison, quickstart
├── SECURITY.md                      # Threat model, attack matrix, explicit limitations
├── spec/
│   ├── ARCHITECTURE.md              # Canonicalization, runtime binding, RFC 9162 Merkle & checkpoint spec
│   ├── passport-v1.schema.json      # Strict Draft 2020-12 JSON Schema (nested closed objects)
│   └── test-vectors.json            # Cross-language deterministic canonical, salt, manifest & RFC 9162 vectors
├── verifier/
│   ├── verify-passport.mjs          # Zero-dependency 3-key offline verifier CLI & module
│   ├── generate-passport.mjs        # Reference generator for salted manifests, RFC 9162 Merkle & checkpoints
│   └── benchmark.mjs                # Hardware-tagged issuance & verification benchmark
├── tests/
│   └── red-team.test.mjs            # Adversarial & specification test suite (node:test)
└── examples/
    ├── test-signer-public.pem       # Ephemeral test runtime signer public key
    ├── test-notary-public.pem       # Ephemeral test notary public key
    ├── test-log-public.pem          # Ephemeral test transparency-log public key
    ├── valid-passport.json          # Reference valid 3-key anchored passport (leafIndex=1, treeSize=3)
    ├── tampered-passport.json       # Copy with 1-byte tamper in contentSha256
    └── mcp-flight-recorder-demo.mjs # End-to-end offline MCP demo with demonstration checkpoint
```

---

## 8. Roadmap

1. **Append-Only Consistency Proofs & Witness Cosigning:** Implement RFC 6962 / RFC 9162 consistency proof verification between sequential checkpoints and multi-witness checkpoint signatures to detect log equivocation.
2. **MCP & Agent Runtime Middleware:** Production middleware for Model Context Protocol (MCP) servers emitting salted `machine-transaction-passport/v1` proofs with optional IETF SCITT / Sigstore Rekor anchoring backends.
3. **External Cryptographic Audit:** Independent review of canonicalization, key-rotation policies, and formal verification of the offline verifier.
