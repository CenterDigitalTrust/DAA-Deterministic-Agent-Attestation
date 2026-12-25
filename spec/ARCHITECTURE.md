# DAA Architecture Specification (`machine-transaction-passport/v1` — Hardened Format)

> **Breaking Change Notice:** This specification is **incompatible with the initial v1 draft**. Passports generated under the earlier single-key / unprefixed format with `merkleProof[].position` and unsigned `anchor.logId` are rejected by this verifier.

---

## 1. End-to-End 3-Key Attestation Lifecycle

```mermaid
sequenceDiagram
    participant Agent as Autonomous AI Agent
    participant Runtime as Private Runtime - Signer Key
    participant Log as Transparency Log - Log Key
    participant Notary as Attestation Notary - Notary Key
    participant Auditor as Offline Verifier

    Agent->>Runtime: Execute tool invocation
    Runtime->>Runtime: Generate 32-byte private salt and compute salted contentSha256
    Runtime->>Runtime: Compute manifestHashSha256 and sign daa:v1:manifest
    Runtime->>Log: Submit manifestHashSha256 Zero-Disclosure
    Log->>Log: Build 0x00 leaf and 0x01 sorted-pair Merkle tree
    Log->>Log: Sign daa:v1:checkpoint with Log Key
    Log-->>Notary: Return merkleRoot, merkleProof, signed checkpoint
    Notary->>Notary: Canonicalize claims and sign daa:v1:passport with Notary Key
    Notary-->>Auditor: Export machine-transaction-passport/v1
    Auditor->>Auditor: Verify offline with pinned signer, notary, and log PEM keys
```

---

## 2. Privacy-Preserving Salted Content Commitment

To prevent dictionary or rainbow-table preimage recovery on low-entropy payloads (such as boolean tool responses or short prompts), the private runtime generates a fresh 32-byte cryptographically secure random salt $r \leftarrow \{0,1\}^{256}$ for every action:

$$h_{\text{content}} = \mathrm{SHA256}(r \,\|\, m_{\text{raw}})$$

- The salt $r$ **remains strictly inside the private runtime** and is never serialized into the exported passport.
- If selective disclosure to an authorized investigator is required later, the runtime can reveal $(r, m_{\text{raw}})$ out-of-band so the investigator can recompute $h_{\text{content}}$.

---

## 3. Deterministic Canonical JSON Hashing

Before signing or hashing any JSON object, DAA applies recursive canonicalization $\mathrm{Canon}(\cdot)$:

1. Object keys are sorted recursively in ascending lexicographical UTF-16 code unit order; `undefined` properties are omitted.
2. Non-finite IEEE-754 numbers (`NaN`, `Infinity`, `-Infinity`) throw an error; IEEE-754 negative zero (`-0`) is normalized to `0`.
3. Array element order is preserved; elements are recursively canonicalized.
4. Compact UTF-8 `JSON.stringify` output (no insignificant whitespace) is hashed with SHA-256 to 64 lowercase hex characters:

$$H_{\text{canon}}(\mathcal{C}) = \mathrm{SHA256}(\mathrm{UTF8}(\mathrm{Canon}(\mathcal{C})))$$

---

## 4. Domain-Separated Ed25519 Signatures & Separation of Duties

DAA requires **three distinct pinned Ed25519 keys** (two when `anchor.status !== "anchored"`):

1. **Runtime Signer (`manifest.signer`):** signs `UTF-8("daa:v1:manifest:" + manifest.manifestHashSha256)`.
2. **Transparency Log (`anchor.checkpoint.logPublicKeyHex`):** signs `UTF-8("daa:v1:checkpoint:" + H_canon(checkpointWithoutSignature))`.
3. **Notary (`notary`):** signs `UTF-8("daa:v1:passport:" + H_canon(claimsWithoutPassportSignature))`.

The verifier rejects any passport if:
- `signerPublicKeyHex === notaryPublicKeyHex` (same key used for runtime signing and passport notarization), or
- `logPublicKeyHex` equals either `signerPublicKeyHex` or `notaryPublicKeyHex`, or
- any signature omits its exact domain prefix (`daa:v1:manifest:`, `daa:v1:passport:`, `daa:v1:checkpoint:`).

All embedded public keys must match caller-supplied out-of-band pinned PEM public keys.

---

## 5. RFC 6962-Style Domain-Separated Sorted-Pair Merkle Tree

To prevent second-preimage attacks where an internal node hash could be reinterpreted as a leaf hash, leaves and internal nodes use distinct single-byte prefixes:

- **Leaf hash:**
  $$x_0 = \mathrm{SHA256}(\texttt{0x00} \,\|\, \mathrm{bytes}(\texttt{manifest.manifestHashSha256}))$$
- **Internal node hash:**
  $$H_{\text{node}}(a, b) = \mathrm{SHA256}\!\left(\texttt{0x01} \,\|\, \min_{\text{lex}}(a, b) \,\|\, \max_{\text{lex}}(a, b)\right)$$

Because pairs are sorted lexicographically by raw 32-byte value before hashing, `merkleProof` is a flat array of up to 64 lowercase 64-char hex sibling hashes (`string[]`). No `position` field exists in the schema or verifier.

---

## 6. Anchor Checkpoints, Timestamps, and Explicit Limitations

- When `anchor.status === "anchored"`:
  - `anchor.checkpoint` must be present and strictly match schema (`logId`, `treeSize >= 1`, `rootHash`, `timestamp`, `logKeyId`, `logPublicKeyHex`, `signature`).
  - Caller **must** supply a pinned `--log <log-public.pem>` key; otherwise verification returns `INVALID` (`anchorVerified: false`).
  - `checkpoint.rootHash` must equal `merkleRoot`, and the `daa:v1:checkpoint:` signature must verify under the pinned log key → returns `anchorVerified: true`.
- When `anchor.status` is `"simulated"`, `"pending"`, or `"failed"`:
  - `anchor.checkpoint` must be `null`.
  - Verification outputs `anchorVerified: false`.
- **Self-asserted `action.createdAt`:** `action.createdAt` is declared by the signer itself; only a verified `anchor.checkpoint.timestamp` provides an independent log timestamp.
- **No consistency proofs yet:** Verifying a single inclusion proof confirms membership of `manifestHashSha256` inside `checkpoint.rootHash`, but does **not** prove log completeness, detect omitted actions before logging, or verify append-only consistency across sequential tree heads. Consistency proofs are not yet implemented.
