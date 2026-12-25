# Contributing to DAA: Deterministic Agent Attestation

We welcome contributions from AI safety researchers, cryptographers, and systems engineers working on verifiable oversight of autonomous agents.

## Design Principles

1. **Zero-LLM Core:** The specification and reference verifier must remain strictly deterministic with zero language-model calls.
2. **Zero External Dependencies in Verifier:** `verifier/verify-passport.mjs` and `tests/red-team.test.mjs` must rely solely on Node.js standard library modules (`node:crypto`, `node:fs`, `node:test`) to minimize supply-chain risk and simplify independent audits.
3. **Zero-Disclosure Proof Export:** Any schema proposal must preserve confidentiality by excluding raw prompts, raw payloads, storage URIs, and personal/client metadata from exported passports.
4. **Cross-Language Test Vectors:** Any change to canonicalization or Merkle hashing must include deterministic test vectors in `spec/test-vectors.json`.

## Running Checks Locally

```bash
node --test tests/red-team.test.mjs
node verifier/verify-passport.mjs examples/valid-passport.json examples/test-public-key.pem
node examples/mcp-flight-recorder-demo.mjs
node verifier/benchmark.mjs 1000
```

## Licensing

By submitting a contribution, you agree that your work will be licensed under the **Apache License 2.0** (`LICENSE`).
