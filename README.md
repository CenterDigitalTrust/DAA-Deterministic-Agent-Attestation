# DAA: Deterministic Agent Attestation

[![DAA Verification & Red-Team CI](https://github.com/CenterDigitalTrust/DAA-Deterministic-Agent-Attestation/actions/workflows/ci.yml/badge.svg)](https://github.com/CenterDigitalTrust/DAA-Deterministic-Agent-Attestation/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Runtime](https://img.shields.io/badge/Node.js-%3E%3D18-brightgreen.svg)](verifier/verify-passport.mjs)
[![Dependencies](https://img.shields.io/badge/Dependencies-0_(stdlib_only)-success.svg)](verifier/verify-passport.mjs)
[![Oversight](https://img.shields.io/badge/AI_Safety-Zero--LLM_Deterministic_Oversight-8a2be2.svg)](spec/ARCHITECTURE.md)
[![Privacy](https://img.shields.io/badge/Export-Zero--Disclosure_Proof-0ea5e9.svg)](spec/passport-v1.schema.json)

> **Tamper-evident, zero-LLM cryptographic attestation and offline verification for autonomous AI agent oversight.**  
> Maintained by **NGO "Center for Digital Trust"** under the Apache-2.0 License.

---

## 1. The AI Safety Problem: Why Deterministic Oversight Matters

Autonomous AI agents now execute multi-step tool calls, code edits, data retrievals, and inter-agent delegations at machine speed. Auditing those actions with *another* LLM ("LLM-as-a-Judge") introduces non-determinism, prompt-injection susceptibility, silent log truncation, and unverifiable prose summaries.

**DAA (Deterministic Agent Attestation)** replaces probabilistic post-hoc narratives with **strictly deterministic, offline-verifiable cryptographic proofs** (`machine-transaction-passport/v1`):

| Property | Probabilistic LLM-as-a-Judge | DAA (`machine-transaction-passport/v1`) |
|---|---|---|
| **Verification Determinism** | Stochastic (prompt & seed sensitive) | **100% deterministic boolean predicate** $\mathcal{V} \in \{0, 1\}$ |
| **Prompt-Injection Surface** | High (untrusted logs enter judge context) | **Zero** (no LLM in attestation or verification) |
| **Tamper Detection** | Weak / heuristic | **1-bit sensitivity** (SHA-256 + double Ed25519) |
| **Batch Omission / Log Rewriting** | Undetectable without full replay | **Provable inclusion** via sorted-pair Merkle proof |
| **Confidentiality of Audited Data** | Requires exposing raw logs to judge | **Zero-Disclosure Proof Export** (hashes & proofs only) |
| **Offline Auditability** | Requires model API access | **Air-gapped CLI** (`node:crypto` only, 0 dependencies) |

---

## 2. System Architecture: Zero-Disclosure Proof Export

The core architectural invariant of DAA is a hard cryptographic membrane between the **Private Agent Runtime** and the **Public Attestation Export**. External safety auditors can verify integrity, authenticity, and batch membership completely offline without ever seeing raw prompts, tool payloads, storage URIs, or personal identifiers.

```mermaid
flowchart LR
    subgraph RT["Private Agent Runtime - Confidential Boundary"]
        A["Autonomous AI Agent Tool Call"] --> B["Raw Payload and Context - Never Exported"]
        B --> C["SHA-256 Commitment: contentSha256 and manifestHashSha256"]
        C --> D["Runtime Ed25519 Signer: manifest.ed25519Signature"]
    end

    subgraph ATT["Deterministic Attestation Layer - Zero-LLM"]
        D --> E["Sorted-Pair SHA-256 Merkle Batcher"]
        E --> F["Transparency Log Anchor: merkleRoot and logId"]
        F --> G["Canonical JSON and Outer Ed25519 passportSignature"]
    end

    subgraph PUB["Zero-Disclosure Export and Offline Audit"]
        G --> H["machine-transaction-passport/v1 - Hashes and Proofs Only"]
        K["Out-of-Band Pinned Ed25519 Public Key PEM"] --> V
        H --> V["Offline Verifier CLI: verify-passport.mjs"]
        V --> R{"Deterministic Verdict: VALID or INVALID"}
    end
```

---

## 3. Formal Cryptographic Specification

Let $\mathrm{Canon}(\cdot)$ denote recursive lexicographical JSON canonicalization (see [spec/ARCHITECTURE.md](spec/ARCHITECTURE.md)), and let $H(\cdot) = \mathrm{SHA256}(\cdot)$.

### 3.1. Double Ed25519 Signature Binding
Every exported passport $P = (\mathcal{C}, \sigma_{\text{passport}})$ enforces **two** cryptographic bindings:

$$h_{\text{content}} = H(m_{\text{raw}}), \qquad h_{\text{manifest}} = H(\mathrm{Canon}(\mathcal{M}_{\text{private}}))$$

$$\sigma_{\text{manifest}} = \mathrm{Sign}_{\text{Ed25519}}(sk_{\text{signer}},\, h_{\text{manifest}})$$

$$\sigma_{\text{passport}} = \mathrm{Sign}_{\text{Ed25519}}(sk_{\text{notary}},\, H(\mathrm{Canon}(\mathcal{C})))$$

where $\mathcal{C}$ is the Zero-Disclosure public projection containing `action`, `manifest`, `merkleRoot`, `merkleProof`, and `anchor`.

### 3.2. Sorted-Pair Merkle Inclusion Proof
Given leaf $x_0 = \mathrm{bytes}(h_{\text{manifest}}) \in \{0,1\}^{256}$ and proof path $\pi = [(p_1, s_1), \dots, (p_k, s_k)]$ with $k \le 64$:

$$x_{i} = H\!\left(\min_{\text{lex}}(x_{i-1}, s_i) \;\|\; \max_{\text{lex}}(x_{i-1}, s_i)\right), \quad i = 1, \dots, k$$

Batch inclusion holds iff $\mathrm{hex}(x_k) = \texttt{merkleRoot}$.

```mermaid
flowchart TD
    L0["Leaf 0: manifestHashSha256 - Target Action"] --> N01["Node 01: SHA-256 of sorted Leaf 0 and Leaf 1"]
    L1["Leaf 1: Sibling Action A - proof step 0"] --> N01
    N01 --> ROOT["merkleRoot: SHA-256 of sorted Node 01 and Leaf 2"]
    L2["Leaf 2: Sibling Action B - proof step 1"] --> ROOT
    ROOT --> ANC["Transparency Log Anchor: status, logId, timestamp"]
```

### 3.3. Offline Verification Predicate
Given a passport document $P$ and an out-of-band pinned public key $pk_{\text{pinned}}$ (never trusting an embedded key alone), the offline verifier evaluates the strict 6-way conjunction:

$$\mathcal{V}(P, pk_{\text{pinned}}) = V_{\text{schema}} \land V_{\text{pin}} \land V_{\text{sig}_{\text{passport}}} \land V_{\text{sig}_{\text{manifest}}} \land V_{\text{merkle}} \land V_{\text{anchor}}$$

A single bit flipped anywhere in $\mathcal{C}$, $h_{\text{content}}$, $h_{\text{manifest}}$, or $\pi$ causes $\mathcal{V}(P, pk_{\text{pinned}}) = 0$ (`INVALID`).

---

## 4. 10-Second Offline Quickstart

Requires **Node.js >= 18** with **zero external npm dependencies** (built-in `node:crypto` and `node:fs` only).

### Verify a valid reference passport (`VALID`, exit code `0`)
```bash
node verifier/verify-passport.mjs examples/valid-passport.json examples/test-public-key.pem
```

### Detect a 1-byte tamper (`INVALID`, exit code `1`)
```bash
node verifier/verify-passport.mjs examples/tampered-passport.json examples/test-public-key.pem
```

### Run the 8-vector Red-Team & Specification Test Suite (`node:test`, 0 deps)
```bash
node --test tests/red-team.test.mjs
```

### Run the Offline MCP Flight-Recorder Middleware Demo (3 batched tool calls → Zero-Disclosure Passport)
```bash
node examples/mcp-flight-recorder-demo.mjs
```

### Run the Single-Core Throughput Benchmark (1,000 iterations)
```bash
node verifier/benchmark.mjs 1000
```

| Operation (1,000 iterations, single CPU core, 0 GPU, 0 LLM calls) | Avg Latency | Throughput |
|---|---:|---:|
| **Double Ed25519 Attestation Signing** (`Canon` + SHA-256 + 2x Ed25519) | **0.245 ms** | **~4,089 passports/sec** |
| **Full Offline Verification** (Schema + Key Pin + 2x Ed25519 + Merkle + Anchor) | **2.054 ms** (p95: 4.419 ms) | **~487 passports/sec** |

*Measured locally on Node.js v24.16.0 with zero external dependencies (`node:crypto` stdlib only).*

```mermaid
sequenceDiagram
    participant Auditor as Independent Safety Auditor
    participant CLI as verify-passport.mjs
    participant Key as Pinned Public Key PEM

    Auditor->>CLI: Pass valid-passport.json and test-public-key.pem
    CLI->>Key: Export SPKI DER hex
    CLI->>CLI: 1. Validate strict schema passport-v1
    CLI->>CLI: 2. Assert notary and signer keys match pinned key
    CLI->>CLI: 3. Verify outer Ed25519 passportSignature
    CLI->>CLI: 4. Verify inner Ed25519 manifestSignature
    CLI->>CLI: 5. Fold sorted-pair SHA-256 merkleProof to merkleRoot
    CLI->>CLI: 6. Check anchor status and logId consistency
    CLI-->>Auditor: Return VALID exit 0 or INVALID exit 1
```

---

## 5. Repository Structure

```text
DAA-Deterministic-Agent-Attestation/
├── .github/workflows/
│   └── ci.yml                       # Automated CI on Node.js 18, 20, and 22
├── CITATION.cff                     # Academic citation metadata (BibTeX/APA)
├── CONTRIBUTING.md                  # Contribution guidelines and zero-dependency invariants
├── LICENSE                          # Apache-2.0 (NGO "Center for Digital Trust")
├── README.md                        # Formal overview, diagrams, equations, benchmarks & quickstart
├── SECURITY.md                      # Threat model, attack matrix, and scope boundaries
├── spec/
│   ├── ARCHITECTURE.md              # Formal canonicalization, double-signing & Merkle spec
│   ├── passport-v1.schema.json      # JSON Schema (Draft 2020-12) for machine-transaction-passport/v1
│   └── test-vectors.json            # Cross-language deterministic canonical & Merkle test vectors
├── verifier/
│   ├── verify-passport.mjs          # Zero-dependency offline Node.js verifier CLI
│   └── benchmark.mjs                # Single-core signing & verification throughput benchmark
├── tests/
│   └── red-team.test.mjs            # 8-case adversarial & spec compliance test suite (node:test)
└── examples/
    ├── test-public-key.pem          # Ephemeral Ed25519 test public key (signing key discarded)
    ├── valid-passport.json          # Valid reference passport with 2-level Merkle proof
    ├── tampered-passport.json       # Identical copy with 1-byte tamper in contentSha256
    └── mcp-flight-recorder-demo.mjs # End-to-end offline MCP tool-call attestation demo
```

---

## 6. Research & Engineering Roadmap

1. **MCP & Autonomous Agent Middleware:** Drop-in deterministic flight-recorder middleware for Model Context Protocol (MCP) servers and agent runtimes to emit `machine-transaction-passport/v1` attestations on every tool call.
2. **Local Red-Teaming & Oversight Testbed:** Reproducible offline benchmark simulating prompt-injection, log-truncation, key-substitution, and equivocation attacks against autonomous agent audit trails.
3. **External Cryptographic & Formal Audit:** Independent third-party security audit of canonicalization invariants, sorted-pair Merkle proofs, key-rotation lifecycle, and transparency-log anchoring properties.
