# DAA Architecture Specification (`machine-transaction-passport/v1` — Hardened Format)

> **Breaking Change Notice:** This specification is **incompatible with the initial v1 draft**. Passports generated under the earlier format (unrecomputed `manifestHashSha256`, single-key / unprefixed signatures, sorted-pair Merkle proofs or `merkleProof[].position`, unsigned `anchor.logId`) are rejected by this verifier.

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
    Runtime->>Runtime: Compute canonical manifestHashSha256 over action and manifest fields
    Runtime->>Runtime: Sign daa:v1:manifest with Signer Key
    Runtime->>Log: Submit manifestHashSha256 Zero-Disclosure
    Log->>Log: Append leaf to RFC 6962/9162 ordered Merkle tree
    Log->>Log: Sign daa:v1:checkpoint with Log Key
    Log-->>Notary: Return leafIndex, treeSize, merkleRoot, merkleProof, signed checkpoint
    Notary->>Notary: Canonicalize claims and sign daa:v1:passport with Notary Key
    Notary-->>Auditor: Export machine-transaction-passport/v1
    Auditor->>Auditor: Recompute manifestHashSha256 and verify 3 keys plus RFC 9162 proof offline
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

## 4. Runtime-Bound `manifestHashSha256` & Role Responsibility

To prevent a compromised notary from altering action metadata (`action.capabilityId`, `action.executionMode`, `action.createdAt`, `action.status`, `action.id`) or swapping `manifest.contentSha256` and re-signing the outer passport, the runtime binds all seven fields into `manifest.manifestHashSha256`:

```json
{
  "action": {
    "capabilityId": "<action.capabilityId>",
    "createdAt": "<action.createdAt>",
    "executionMode": "<action.executionMode>",
    "id": "<action.id>",
    "status": "<action.status>"
  },
  "manifest": {
    "contentSha256": "<manifest.contentSha256>",
    "id": "<manifest.id>"
  }
}
```

$$h_{\text{manifest}} = H_{\text{canon}}(\text{runtimePreimage})$$

- **Role ownership of `action.status`:** In DAA, `action.status` (`"ATTESTED"`, `"VERIFIED"`, `"RECORDED"`) is assigned by the **runtime** at action capture time and cryptographically bound inside `manifestHashSha256`. The **notary** does not mutate `action.*`; the notary only attests to the assembled passport claims (`issuer`, `leafIndex`, `treeSize`, `merkleRoot`, `merkleProof`, `anchor`) via `passportSignature`.
- **Role ownership of `issuer`:** The top-level `issuer` URI identifies the **passport-issuing notary service** (the authority controlling the `notary` key). It is intentionally outside the runtime's `manifestHashSha256` and is attested solely by `passportSignature`. Auditors that require a specific issuer identifier must verify `passport.issuer` against the expected URI bound to their pinned notary public key.
- **Verifier check (`manifestHashMatch`):** Offline verifiers MUST independently recompute `computeManifestHash({ action, manifest })` and reject the passport as `INVALID` if it does not equal `manifest.manifestHashSha256`.

---

## 5. Domain-Separated Ed25519 Signatures & Separation of Duties

DAA requires **three distinct pinned Ed25519 keys** (two when `anchor.status !== "anchored"`):

1. **Runtime Signer (`manifest.signer`):** signs `UTF-8("daa:v1:manifest:" + manifest.manifestHashSha256)`.
2. **Transparency Log (`anchor.checkpoint.logPublicKeyHex`):** signs `UTF-8("daa:v1:checkpoint:" + H_canon(checkpointWithoutSignature))`.
3. **Notary (`notary`):** signs `UTF-8("daa:v1:passport:" + H_canon(claimsWithoutPassportSignature))`.

The verifier rejects any passport if:
- `signerPublicKeyHex === notaryPublicKeyHex`, or
- `logPublicKeyHex` equals either `signerPublicKeyHex` or `notaryPublicKeyHex`, or
- any signature omits its exact domain prefix (`daa:v1:manifest:`, `daa:v1:passport:`, `daa:v1:checkpoint:`).

All embedded public keys must match caller-supplied out-of-band pinned PEM public keys.

---

## 6. RFC 6962 / RFC 9162 Ordered Merkle Tree & Inclusion Proofs

DAA uses standard **RFC 6962 §2.1 / RFC 9162 §2.1** ordered Merkle trees (no pair sorting, no `position` field inside `merkleProof`):

- **Leaf hash:**
  $$L_i = \mathrm{SHA256}(\texttt{0x00} \,\|\, \mathrm{bytes}(\texttt{manifestHashSha256}_i))$$
- **Internal node hash (strict left/right order):**
  $$H_{\text{node}}(\text{left}, \text{right}) = \mathrm{SHA256}(\texttt{0x01} \,\|\, \text{left} \,\|\, \text{right})$$
- **Merkle Tree Hash (MTH):** For $n = \texttt{treeSize} = 1$, $\mathrm{MTH}(\{d_0\}) = L_0$. For $n > 1$, let $k$ be the largest power of two strictly less than $n$; then $\mathrm{MTH}(D_{0:n}) = H_{\text{node}}(\mathrm{MTH}(D_{0:k}), \mathrm{MTH}(D_{k:n}))$.
- **Inclusion verification (RFC 9162 §2.1.3.2):** Given `leafIndex` ($0 \le \texttt{leafIndex} < \texttt{treeSize}$), `treeSize` ($\ge 1$), and `merkleProof` (`string[]` of 64-hex sibling digests):
  1. Set `fn = leafIndex`, `sn = treeSize - 1`, `r = SHA256(0x00 || bytes(manifestHashSha256))`.
  2. For each sibling `p` in `merkleProof`:
     - If `sn === 0`, reject (`false`).
     - If `(fn & 1) === 1` or `fn === sn`: `r = SHA256(0x01 || p || r)` (left sibling); while `(fn & 1) === 0` and `fn !== 0`, right-shift `fn` and `sn`.
     - Else: `r = SHA256(0x01 || r || p)` (right sibling).
     - Right-shift `fn` and `sn` by 1.
  3. Accept iff `sn === 0` and `hex(r) === merkleRoot`.

---

## 7. Anchor Checkpoints, Timestamps, and Explicit Limitations

- When `anchor.status === "anchored"`:
  - `anchor.checkpoint` must be present and strictly match schema (`logId`, `treeSize >= 1`, `rootHash`, `timestamp`, `logKeyId`, `logPublicKeyHex`, `signature`).
  - Caller **must** supply a pinned `--log <log-public.pem>` key; otherwise verification returns `INVALID` (`anchorVerified: false`).
  - `checkpoint.rootHash` must equal `merkleRoot`, `checkpoint.treeSize` must equal `passport.treeSize`, and the `daa:v1:checkpoint:` signature must verify under the pinned log key → returns `anchorVerified: true`.
- **Fail-closed anchor policy (`--require-anchor` by default):** By default (`requireAnchor: true`), the offline verifier rejects any passport without a cryptographically verified transparency-log checkpoint (`INVALID`, CLI exit code `1`). This prevents a compromised notary from stripping `anchor.status` down to `"simulated"` and re-signing the passport so automated scripts checking only exit code `0` silently accept an unanchored proof.
- When `anchor.status` is `"simulated"`, `"pending"`, or `"failed"`:
  - `anchor.checkpoint` must be `null`.
  - Inclusion proof geometry is still checked against `(leafIndex, treeSize, merkleRoot)`, `anchorVerified` is always `false`, and verification returns `INVALID` unless the caller explicitly opts in with `--allow-unanchored` (`{ requireAnchor: false }`).
- **Self-asserted `action.createdAt`:** `action.createdAt` is declared by the runtime signer; only a verified `anchor.checkpoint.timestamp` provides an independent log timestamp.
- **No consistency proofs yet:** Verifying a single inclusion proof confirms membership of `manifestHashSha256` at `leafIndex` inside `checkpoint.rootHash` for `checkpoint.treeSize`, but does **not** prove log completeness, detect actions omitted before logging, or verify append-only consistency across sequential tree heads. Consistency proofs are not yet implemented.
