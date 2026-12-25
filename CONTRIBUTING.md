# Contributing to DAA: Deterministic Agent Attestation

We welcome contributions from AI safety researchers, cryptographers, and systems engineers working on verifiable oversight of autonomous agents.

## Design Principles

1. **Zero-LLM Core:** The specification and reference verifier must remain deterministic with zero language-model calls.
2. **Zero External Dependencies:** `verifier/verify-passport.mjs`, `verifier/generate-passport.mjs`, and `tests/red-team.test.mjs` must use only Node.js standard library modules across Node 18, 20, and 22.
3. **Strict Closed Schemas & Salted Privacy:** Every object in `machine-transaction-passport/v1` forbids unknown properties (`additionalProperties: false`), and content commitments use a 32-byte private salt that never leaves the runtime.
4. **TDD & Cross-Language Vectors:** Security fixes must begin with a failing test in `tests/red-team.test.mjs` and keep `spec/test-vectors.json` synchronized.

## Running Checks Locally

```bash
node --test tests/red-team.test.mjs
node verifier/verify-passport.mjs examples/valid-passport.json \
  --signer examples/test-signer-public.pem \
  --notary examples/test-notary-public.pem \
  --log examples/test-log-public.pem
node examples/mcp-flight-recorder-demo.mjs
node verifier/benchmark.mjs 1000
```

## Licensing

Contributions are licensed under the **Apache License 2.0** (`LICENSE`).
