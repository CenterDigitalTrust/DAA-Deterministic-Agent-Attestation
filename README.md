# DAA: Deterministic Agent Attestation

Open-source cryptographic specification and zero-dependency offline verifier for **tamper-evident, deterministic oversight of autonomous AI agents**.

Licensed under **Apache-2.0** by **NGO "Center for Digital Trust"**.

---

## Why Deterministic Attestation for AI Safety?

Autonomous AI agents increasingly execute multi-step tool calls, code edits, data retrievals, and inter-agent handoffs at machine speed. Relying on another LLM to summarize or judge what an agent did introduces non-determinism, prompt-injection risk, and unverifiable prose logs.

**DAA (Deterministic Agent Attestation)** replaces probabilistic post-hoc auditing with strictly deterministic cryptographic evidence:

- **Zero-LLM Verification:** Canonical JSON serialization + SHA-256 digests + Ed25519 signatures + SHA-256 Merkle inclusion proofs. Given the same inputs and pinned public key, any auditor gets the exact same boolean verdict offline.
- **Double-Signature Binding:** An execution manifest signature binds the agent's action digest, while an outer passport signature binds the exported attestation claims, Merkle batch root, and transparency-log anchor metadata.
- **Zero-Disclosure Proof Export:** Exported `machine-transaction-passport/v1` artifacts contain **no raw prompts, no raw payloads, no storage URIs, and no personal or client metadata** — only cryptographic hashes, signatures, Merkle inclusion paths, and minimal action metadata. External auditors can verify integrity and batch inclusion without accessing confidential data.

---

## 10-Second Offline Quickstart

Requires **Node.js >= 18** with **zero external npm dependencies** (uses only built-in `node:crypto` and `node:fs`).

### 1. Verify a valid attestation passport
```bash
node verifier/verify-passport.mjs examples/valid-passport.json examples/test-public-key.pem
```
Expected output: `VALID` (exit code `0`).

### 2. Detect a 1-byte tamper
```bash
node verifier/verify-passport.mjs examples/tampered-passport.json examples/test-public-key.pem
```
Expected output: `INVALID` (exit code `1`), identifying the exact failed cryptographic checks.

---

## Repository Structure

```text
deterministic-agent-attestation/
├── LICENSE                         # Apache-2.0 (NGO "Center for Digital Trust")
├── README.md                       # Overview, quickstart, and AI Safety roadmap
├── SECURITY.md                     # Threat model, guarantees, and out-of-scope risks
├── spec/
│   ├── ARCHITECTURE.md             # Canonical hashing, Ed25519, Merkle, Zero-Disclosure Export
│   └── passport-v1.schema.json     # JSON Schema (Draft 2020-12) for machine-transaction-passport/v1
├── verifier/
│   └── verify-passport.mjs         # Zero-dependency offline Node.js verifier CLI
└── examples/
    ├── test-public-key.pem         # Ephemeral test Ed25519 public key for example verification
    ├── valid-passport.json         # Reference valid attestation passport
    └── tampered-passport.json      # Reference passport with a 1-byte tamper
```

---

## Roadmap

1. **MCP & Agent Framework Middleware:** Drop-in deterministic flight-recorder middleware for Model Context Protocol (MCP) servers and autonomous agent runtimes to emit `machine-transaction-passport/v1` proofs automatically on every tool invocation.
2. **Local Red-Teaming & Oversight Testbed:** Reproducible offline harness for simulating prompt-injection, log-truncation, replay, and equivocation attacks against agent audit trails.
3. **External Cryptographic & Formal Audit:** Independent third-party review of the canonicalization rules, Merkle inclusion verifier, key-rotation lifecycle, and transparency-log anchoring invariants.
