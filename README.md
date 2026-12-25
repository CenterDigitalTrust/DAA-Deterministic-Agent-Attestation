# DAA: Deterministic Agent Attestation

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
    subgraph RT["Private Agent Runtime (Confidential Boundary)"]
        A["Autonomous AI Agent<br/>Tool Call / Action"] --> B["Raw Payload & Context<br/>(Never Exported)"]
        B --> C["SHA-256 Commitment<br/>contentSha256 & manifestHashSha256"]
        C --> D["Runtime Ed25519 Signer<br/>manifest.ed25519Signature"]
    end

    subgraph ATT["Deterministic Attestation Layer (Zero-LLM)"]
        D --> E["Sorted-Pair SHA-256<br/>Merkle Batcher"]
        E --> F["Transparency Log Anchor<br/>merkleRoot + logId"]
        F --> G["Canonical JSON + Outer Ed25519<br/>passportSignature"]
    end

    subgraph PUB["Zero-Disclosure Export & Offline Audit"]
        G --> H["machine-transaction-passport/v1<br/>(Hashes + Proofs Only)"]
        K["Out-of-Band Pinned<br/>Ed25519 Public Key (.pem)"] --> V
        H --> V["Offline Verifier CLI<br/>verify-passport.mjs (0 deps)"]
        V --> R{"Deterministic Verdict<br/>VALID (0) / INVALID (1)"}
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
    L0["Leaf 0: manifestHashSha256<br/>(Target Action)"] --> N01["Node 01 = SHA256(sort(Leaf 0, Leaf 1))"]
    L1["Leaf 1: Sibling Action A<br/>(merkleProof[0])"] --> N01
    N01 --> ROOT["merkleRoot = SHA256(sort(Node 01, Leaf 2))"]
    L2["Leaf 2: Sibling Action B<br/>(merkleProof[1])"] --> ROOT
    ROOT --> ANC["Transparency Log Anchor<br/>(status + logId + trustedTimestampIso)"]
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

```mermaid
sequenceDiagram
    participant Auditor as Independent Safety Auditor
    participant CLI as verify-passport.mjs (Offline)
    participant Key as Pinned Public Key (.pem)

    Auditor->>CLI: Pass valid-passport.json + test-public-key.pem
    CLI->>Key: Export SPKI DER hex (pinnedKeyHex)
    CLI->>CLI: 1. Validate strict schema (passport-v1)
    CLI->>CLI: 2. Assert notary & signer keys == pinnedKeyHex
    CLI->>CLI: 3. Verify outer Ed25519 passportSignature
    CLI->>CLI: 4. Verify inner Ed25519 manifestSignature
    CLI->>CLI: 5. Fold sorted-pair SHA-256 merkleProof == merkleRoot
    CLI->>CLI: 6. Check anchor status/logId consistency
    CLI-->>Auditor: VALID (exit 0) / INVALID (exit 1)
```

---

## 5. Repository Structure

```text
DAA-Deterministic-Agent-Attestation/
├── LICENSE                         # Apache-2.0 (NGO "Center for Digital Trust")
├── README.md                       # Formal overview, diagrams, equations, and quickstart
├── SECURITY.md                     # Threat model, attack matrix, and scope boundaries
├── spec/
│   ├── ARCHITECTURE.md             # Formal canonicalization, double-signing & Merkle spec
│   └── passport-v1.schema.json     # JSON Schema (Draft 2020-12) for machine-transaction-passport/v1
├── verifier/
│   └── verify-passport.mjs         # Zero-dependency offline Node.js verifier CLI
└── examples/
    ├── test-public-key.pem         # Ephemeral Ed25519 test public key (signing key discarded)
    ├── valid-passport.json         # Valid reference passport with 2-level Merkle proof
    └── tampered-passport.json      # Identical copy with 1-byte tamper in contentSha256
```

---

## 6. Research & Engineering Roadmap

1. **MCP & Autonomous Agent Middleware:** Drop-in deterministic flight-recorder middleware for Model Context Protocol (MCP) servers and agent runtimes to emit `machine-transaction-passport/v1` attestations on every tool call.
2. **Local Red-Teaming & Oversight Testbed:** Reproducible offline benchmark simulating prompt-injection, log-truncation, key-substitution, and equivocation attacks against autonomous agent audit trails.
3. **External Cryptographic & Formal Audit:** Independent third-party security audit of canonicalization invariants, sorted-pair Merkle proofs, key-rotation lifecycle, and transparency-log anchoring properties.
