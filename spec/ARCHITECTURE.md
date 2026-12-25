# DAA Architecture Specification (`machine-transaction-passport/v1`)

## 1. Design Goal

**DAA (Deterministic Agent Attestation)** enables independent, offline, zero-LLM verification of actions performed by autonomous AI agents while preserving strict confidentiality through **Zero-Disclosure Proof Export**.

---

## 2. Canonical JSON Hashing

Before signing or hashing any JSON object:

1. All object keys are sorted recursively in lexicographical (UTF-16 code unit) order.
2. Properties with value `undefined` are omitted.
3. Non-finite numbers (`NaN`, `Infinity`, `-Infinity`) are rejected; `-0` is normalized to `0`.
4. Arrays preserve element order; each element is recursively canonicalized.
5. The resulting structure is serialized with `JSON.stringify` (no insignificant whitespace) and hashed with **SHA-256** over UTF-8 bytes, encoded as 64 lowercase hexadecimal characters.

```text
claimsHash = SHA-256( canonicalJson(claimsWithoutPassportSignature) )
```

---

## 3. Double Ed25519 Signature Binding

Every `machine-transaction-passport/v1` document carries **two** distinct Ed25519 signatures (128 lowercase hex characters each):

1. **Inner Manifest Signature (`manifest.ed25519Signature`):**
   - Signed by `manifest.signer` over the UTF-8 hex string `manifest.manifestHashSha256`.
   - Proves that the private execution manifest (which commits to `contentSha256` and execution context) was sealed at runtime.
2. **Outer Passport Signature (`passportSignature`):**
   - Signed by `notary` over `hashCanonicalJson(claims)` (every top-level field except `passportSignature`).
   - Binds the public projection (`action`, `manifest`, `merkleRoot`, `merkleProof`, `anchor`) into a single immutable export.

Public keys are represented in SPKI DER hex (`302a300506032b6570032100` + 32-byte raw Ed25519 public key) and **must** be verified against a pinned PEM public key supplied out-of-band by the verifier.

---

## 4. Sorted-Pair SHA-256 Merkle Inclusion Proofs

Multiple attested manifests are grouped into a batch and committed into a binary SHA-256 Merkle tree using **sorted-pair hashing** (`sortPairs: true`):

- Leaf value: raw 32-byte buffer decoded from `manifest.manifestHashSha256`.
- At each level of `merkleProof`, the current 32-byte hash `current` and sibling 32-byte hash `sibling` are compared lexicographically (`Buffer.compare(current, sibling) <= 0`), concatenated in sorted order, and hashed with SHA-256.
- After processing all proof nodes, the resulting 32-byte buffer must equal `merkleRoot`.

Sorted-pair hashing guarantees deterministic verification across implementations without ambiguity over left/right ordering.

---

## 5. Zero-Disclosure Proof Export

Internal agent runtimes often handle sensitive documents, tool arguments, credentials, or personal data. Under DAA's **Zero-Disclosure Proof Export** invariant:

- Raw inputs, raw outputs, storage URIs, and personal/client metadata **never** enter the exported passport.
- Only `contentSha256`, `manifestHashSha256`, `merkleRoot`, `merkleProof`, key identifiers, and minimal action metadata are exported.
- An external oversight body can confirm authenticity, immutability, and batch membership completely offline using only the passport JSON and pinned public key.
