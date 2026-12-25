#!/usr/bin/env node
/**
 * DAA Offline MCP Flight-Recorder Middleware Demo (0 external dependencies)
 *
 * Demonstrates end-to-end Zero-Disclosure Proof Export for 3 simulated MCP tool calls:
 *   1. Intercepts confidential tool inputs/outputs inside the private runtime boundary.
 *   2. Seals each invocation into a SHA-256 + Ed25519 manifest without exporting raw payloads.
 *   3. Batches all 3 manifests into a sorted-pair SHA-256 Merkle tree.
 *   4. Exports a machine-transaction-passport/v1 for invocation #2 and verifies it offline.
 */

import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { hashCanonicalJson, verifyPassportOffline } from "../verifier/verify-passport.mjs";

function sha256Hex(str) {
  return createHash("sha256").update(str, "utf8").digest("hex");
}

function pairHash(aBuf, bBuf) {
  const pair = Buffer.compare(aBuf, bBuf) <= 0 ? Buffer.concat([aBuf, bBuf]) : Buffer.concat([bBuf, aBuf]);
  return createHash("sha256").update(pair).digest();
}

// Ephemeral in-memory Ed25519 runtime keypair (never written to disk)
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const pubPem = publicKey.export({ format: "pem", type: "spki" }).toString();
const pubHex = publicKey.export({ format: "der", type: "spki" }).toString("hex");
const keyRef = { keyId: "mcp-flight-recorder-demo-v1", publicKeyHex: pubHex };

// Step 1: Simulated confidential MCP tool invocations inside private runtime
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

// Step 2: Seal each invocation deterministically into a runtime manifest
const sealed = privateInvocations.map((inv, idx) => {
  const contentSha256 = hashCanonicalJson({ input: inv.secretInput, output: inv.secretOutput });
  const manifestId = randomUUID();
  const manifestHashSha256 = sha256Hex(`manifest:${manifestId}:${inv.tool}:${contentSha256}`);
  const ed25519Signature = sign(null, Buffer.from(manifestHashSha256, "utf8"), privateKey).toString("hex");
  return {
    index: idx,
    tool: inv.tool,
    actionId: randomUUID(),
    manifestId,
    contentSha256,
    manifestHashSha256,
    ed25519Signature,
  };
});

// Step 3: Build a 3-leaf sorted-pair SHA-256 Merkle batch
const leaves = sealed.map((s) => Buffer.from(s.manifestHashSha256, "hex"));
const node01 = pairHash(leaves[0], leaves[1]);
const merkleRoot = pairHash(node01, leaves[2]).toString("hex");

// Export Zero-Disclosure passport for invocation #2 (index 1: validate_json_schema)
const target = sealed[1];
const merkleProofForTarget = [
  { position: "left", data: leaves[0].toString("hex") },
  { position: "right", data: leaves[2].toString("hex") },
];

const claims = {
  schema: "machine-transaction-passport/v1",
  issuer: "https://centerfordigitaltrust.org/daa/v1",
  notary: keyRef,
  action: {
    id: target.actionId,
    status: "ATTESTED",
    capabilityId: `mcp:${target.tool}`,
    executionMode: "mcp_flight_recorder",
    createdAt: new Date().toISOString(),
  },
  manifest: {
    id: target.manifestId,
    contentSha256: target.contentSha256,
    manifestHashSha256: target.manifestHashSha256,
    signer: keyRef,
    ed25519Signature: target.ed25519Signature,
  },
  merkleRoot,
  merkleProof: merkleProofForTarget,
  anchor: {
    status: "anchored",
    logId: "demo-transparency-log-batch-001",
    trustedTimestampIso: new Date().toISOString(),
  },
};

const passportSignature = sign(null, Buffer.from(hashCanonicalJson(claims), "utf8"), privateKey).toString("hex");
const exportedPassport = { ...claims, passportSignature };

// Step 4: Verify exported passport offline AND verify Zero-Disclosure invariant
const exportedJson = JSON.stringify(exportedPassport);
const zeroDisclosureClean =
  !exportedJson.includes("CONFIDENTIAL") &&
  !exportedJson.includes("DO NOT EXPORT") &&
  !exportedJson.includes("auditor@example.org") &&
  !exportedJson.includes("model-eval-42");

const verdict = verifyPassportOffline(exportedPassport, pubPem);

console.log(
  JSON.stringify(
    {
      demo: "mcp-flight-recorder-zero-disclosure",
      batchedToolCalls: sealed.length,
      attestedTool: target.tool,
      merkleRoot,
      zeroDisclosureClean,
      offlineVerification: verdict,
    },
    null,
    2,
  ),
);

if (!verdict.valid || !zeroDisclosureClean) {
  process.exit(1);
}
