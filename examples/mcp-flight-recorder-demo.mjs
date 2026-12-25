#!/usr/bin/env node
/**
 * DAA Offline MCP Flight-Recorder Middleware Demo (0 external dependencies)
 *
 * Demonstrates end-to-end Zero-Disclosure Proof Export for 3 simulated MCP tool calls:
 *   1. Uses 3 distinct ephemeral Ed25519 keys (runtime signer, notary, demonstration transparency log).
 *   2. Salted content commitments (32-byte private salt per call) and runtime-bound manifestHashSha256.
 *   3. Batches all 3 manifests into an RFC 6962 / RFC 9162 ordered Merkle tree (0x00 leaf / 0x01 left||right).
 *   4. Signs a clearly labeled DEMONSTRATION checkpoint (not an external production log) and verifies offline.
 */

import { randomUUID } from "node:crypto";
import {
  buildRfc9162MerkleBatch,
  createSaltedManifest,
  createSignedPassport,
  generateEphemeralKeyPair,
  signCheckpoint,
} from "../verifier/generate-passport.mjs";
import { verifyPassportOffline } from "../verifier/verify-passport.mjs";

// 3 distinct ephemeral in-memory keys (never written to disk)
const signerKey = generateEphemeralKeyPair("demo-mcp-runtime-signer-v1");
const notaryKey = generateEphemeralKeyPair("demo-daa-notary-v1");
const demoLogKey = generateEphemeralKeyPair("demo-only-local-log-v1");

// Step 1: Simulated confidential MCP tool invocations inside private runtime boundary
const privateInvocations = [
  {
    tool: "read_policy_doc",
    secretInput: { path: "/restricted/safety-policy.md", user: "auditor@example.org" },
    secretOutput: { clauses: 14, classification: "CONFIDENTIAL" },
  },
  {
    tool: "validate_json_schema",
    secretInput: { payload: { subject: "model-eval-42", score: 0.98 } },
    secretOutput: { valid: true, violations: [] },
  },
  {
    tool: "draft_safety_report",
    secretInput: { evaluationId: "eval-2026-12-25", internalNotes: "DO NOT EXPORT" },
    secretOutput: { status: "READY_FOR_REVIEW" },
  },
];

// Step 2: Seal each invocation with a unique 32-byte private salt + runtime-bound manifest signature
const sealed = privateInvocations.map((inv) => {
  const action = {
    id: randomUUID(),
    status: "ATTESTED",
    capabilityId: `mcp:${inv.tool}`,
    executionMode: "mcp_flight_recorder",
    createdAt: new Date().toISOString(),
  };
  const { manifest, privateSaltHex } = createSaltedManifest({
    content: JSON.stringify({ input: inv.secretInput, output: inv.secretOutput }),
    action,
    signerKey,
  });
  return { tool: inv.tool, action, manifest, privateSaltHex };
});

// Step 3: Build a 3-leaf RFC 6962 / RFC 9162 ordered Merkle batch (0x00 leaf / 0x01 left||right)
const batch = buildRfc9162MerkleBatch(sealed.map((s) => s.manifest.manifestHashSha256));

// Step 4: Sign a clearly labeled DEMONSTRATION checkpoint with the separate demo log key
const targetIndex = 1;
const target = sealed[targetIndex];
const demoCheckpoint = signCheckpoint({
  logId: "demonstration-local-transparency-log",
  treeSize: batch.treeSize,
  rootHash: batch.merkleRoot,
  timestamp: new Date().toISOString(),
  logKey: demoLogKey,
});

const exportedPassport = createSignedPassport({
  notaryKey,
  action: target.action,
  manifest: target.manifest,
  leafIndex: targetIndex,
  treeSize: batch.treeSize,
  merkleRoot: batch.merkleRoot,
  merkleProof: batch.getProof(targetIndex),
  anchor: {
    status: "anchored",
    checkpoint: demoCheckpoint,
  },
});

// Step 5: Verify offline against all 3 pinned public keys AND assert zero secret/salt leakage
const exportedJson = JSON.stringify(exportedPassport);
const zeroDisclosureClean =
  !exportedJson.includes("CONFIDENTIAL") &&
  !exportedJson.includes("DO NOT EXPORT") &&
  !exportedJson.includes("auditor@example.org") &&
  !exportedJson.includes("model-eval-42") &&
  !exportedJson.includes(target.privateSaltHex);

const verdict = verifyPassportOffline(exportedPassport, {
  signerPublicKeyPem: signerKey.publicKeyPem,
  notaryPublicKeyPem: notaryKey.publicKeyPem,
  logPublicKeyPem: demoLogKey.publicKeyPem,
});

console.log(
  JSON.stringify(
    {
      demo: "mcp-flight-recorder-zero-disclosure",
      demonstrationCheckpointOnly: true,
      batchedToolCalls: sealed.length,
      attestedTool: target.tool,
      leafIndex: targetIndex,
      treeSize: batch.treeSize,
      merkleRoot: batch.merkleRoot,
      zeroDisclosureClean,
      offlineVerification: verdict,
    },
    null,
    2,
  ),
);

if (!verdict.valid || !verdict.anchorVerified || !zeroDisclosureClean) {
  process.exit(1);
}
