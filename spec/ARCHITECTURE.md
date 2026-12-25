# DAA Architecture Specification (`machine-transaction-passport/v1`)

This document specifies the formal cryptographic invariants of **DAA (Deterministic Agent Attestation)** for independent, zero-LLM, offline oversight of autonomous AI agents.

---

## 1. End-to-End Attestation Lifecycle

```mermaid
sequenceDiagram
    participant Agent as Autonomous AI Agent
    participant Runtime as Private Execution Runtime
    participant Batcher as Deterministic Merkle Batcher
    participant Log as Append-Only Transparency Log
    participant Auditor as Offline Verifier

    Agent->>Runtime: Execute tool invocation / action
    Runtime->>Runtime: Compute contentSha256 & manifestHashSha256
    Runtime->>Runtime: Sign manifestHashSha256 (Ed25519)
    Runtime->>Batcher: Submit manifestHashSha256 (Zero-Disclosure)
    Batcher->>Batcher: Build sorted-pair SHA-256 Merkle tree
    Batcher->>Log: Anchor merkleRoot -> receive logId & timestamp
    Batcher->>Runtime: Return merkleRoot, merkleProof, anchor
    Runtime->>Runtime: Canonicalize claims & sign passportSignature (Ed25519)
    Runtime-->>Auditor: Export machine-transaction-passport/v1
    Auditor->>Auditor: Verify offline against pinned public key (exit 0/1)
```

---

## 2. Deterministic Canonical JSON Hashing

To guarantee identical digests across programming languages, operating systems, and JSON serializers, DAA defines a strict canonicalization operator $\mathrm{Canon}(\cdot)$:

1. **Objects:** Keys are sorted recursively in ascending lexicographical UTF-16 code unit order; properties with value `undefined` are omitted.
2. **Numbers:** Non-finite IEEE-754 values ($\mathrm{NaN}, +\infty, -\infty$) are rejected with an error; $-0$ is normalized to $0$.
3. **Arrays:** Element ordering is preserved; each element is recursively canonicalized.
4. **Encoding:** Compact UTF-8 JSON with zero insignificant whitespace.

The canonical digest of any claim object $\mathcal{C}$ is:

$$H_{\text{canon}}(\mathcal{C}) = \mathrm{SHA256}\!\left(\mathrm{UTF8}(\mathrm{Canon}(\mathcal{C}))\right) \in \{0\text{--}9, a\text{--}f\}^{64}$$

---

## 3. Double Ed25519 Signature Binding

Every `machine-transaction-passport/v1` carries **two** independent 64-byte (128 lowercase hex character) Ed25519 signatures:

| Signature Field | Signed Message | Key Reference | Purpose |
|---|---|---|---|
| `manifest.ed25519Signature` | $\mathrm{UTF8}(\texttt{manifest.manifestHashSha256})$ | `manifest.signer` | Seals the private runtime manifest at execution time |
| `passportSignature` | $\mathrm{UTF8}(H_{\text{canon}}(\mathcal{C}))$ | `notary` | Binds the exported Zero-Disclosure claims, Merkle path, and anchor |

Public keys are encoded as 44-byte SPKI DER hex strings matching:

```text
302a300506032b6570032100<64-lowercase-hex-raw-ed25519-key>
```

During offline verification, embedded keys are **never** self-trusted. Both `notary.publicKeyHex` and `manifest.signer.publicKeyHex` must match the SPKI DER hex derived from the auditor's out-of-band pinned PEM key:

$$V_{\text{pin}} \iff \left(pk_{\text{notary}} = pk_{\text{pinned}}\right) \land \left(pk_{\text{signer}} = pk_{\text{pinned}}\right)$$

---

## 4. Sorted-Pair SHA-256 Merkle Inclusion Proofs

Batches of attested manifest digests $\{h_1, h_2, \dots, h_n\}$ are committed into a binary SHA-256 Merkle tree using **sorted-pair hashing** (`sortPairs: true`).

For any two 32-byte nodes $a, b \in \{0,1\}^{256}$:

$$H_{\text{pair}}(a, b) = \mathrm{SHA256}\!\left(\min_{\text{lex}}(a, b) \;\|\; \max_{\text{lex}}(a, b)\right)$$

Given leaf $x_0 = \mathrm{bytes}(\texttt{manifest.manifestHashSha256})$ and proof array $\pi = [(p_1, s_1), \dots, (p_k, s_k)]$ ($0 \le k \le 64$):

$$x_i = H_{\text{pair}}(x_{i-1}, \mathrm{bytes}(s_i)) \quad \forall\, i \in \{1, \dots, k\}$$

$$V_{\text{merkle}} \iff \mathrm{hex}(x_k) = \texttt{merkleRoot}$$

Because pair ordering is determined solely by lexicographical byte comparison, verification is immune to left/right encoding ambiguities across independent verifier implementations.

---

## 5. Anchor Consistency Invariant

Without making any network call, the offline verifier enforces strict internal consistency on the `anchor` block:

$$V_{\text{anchor}} \iff \begin{cases} \texttt{anchor.logId} \neq \text{null} \;\land\; \neg\,\mathrm{startsWith}(\texttt{anchor.logId}, \text{"dryrun\_"}) & \text{if } \texttt{anchor.status} = \text{"anchored"} \\ \texttt{anchor.logId} = \text{null} & \text{otherwise} \end{cases}$$

This prevents simulated or unanchored records from masquerading as finalized transparency-log entries.

---

## 6. Zero-Disclosure Proof Export Invariant

Let $\mathcal{D}_{\text{private}}$ be the full runtime execution record (raw prompts, model outputs, tool arguments, file/storage URIs, user/client metadata) and $\mathcal{E}(\mathcal{D}_{\text{private}}) = P$ be the exported passport. DAA enforces:

$$\mathcal{E}(\mathcal{D}_{\text{private}}) \cap \left\{\text{raw payloads},\; \text{storage URIs},\; \text{PII}\right\} = \varnothing$$

Only collision-resistant SHA-256 commitments (`contentSha256`, `manifestHashSha256`), Ed25519 signatures, Merkle inclusion paths, and minimal non-sensitive action metadata cross the trust boundary.
