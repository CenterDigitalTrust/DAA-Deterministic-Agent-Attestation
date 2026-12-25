#!/usr/bin/env node
/**
 * DAA: Deterministic Agent Attestation — Offline Verifier CLI
 * Zero external dependencies (Node.js built-in node:crypto and node:fs only).
 *
 * Usage:
 *   node verifier/verify-passport.mjs <passport.json> <pinned-public-key.pem>
 */

import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";

const SHA256_RE = /^[a-f0-9]{64}$/;
const ED25519_SIG_RE = /^[a-f0-9]{128}$/;
const ED25519_SPKI_HEX_RE = /^302a300506032b6570032100[a-f0-9]{64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_ANCHOR_STATUSES = new Set(["simulated", "anchored", "pending", "failed"]);
const VALID_ACTION_STATUSES = new Set(["ATTESTED", "VERIFIED", "RECORDED"]);

function sortJsonValue(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number in canonical JSON: ${value}`);
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sortJsonValue(item === undefined ? null : item));
  }
  if (typeof value === "object") {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) {
        sorted[key] = sortJsonValue(value[key]);
      }
    }
    return sorted;
  }
  throw new Error(`Unsupported value type: ${typeof value}`);
}

export function hashCanonicalJson(value) {
  const canonical = JSON.stringify(sortJsonValue(value));
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function verifySortedPairMerkleProof(leafHex, proof, expectedRootHex) {
  if (!SHA256_RE.test(leafHex) || !SHA256_RE.test(expectedRootHex) || !Array.isArray(proof)) {
    return false;
  }
  if (proof.length > 64) return false;
  let current = Buffer.from(leafHex, "hex");
  for (const node of proof) {
    if (!node || typeof node !== "object") return false;
    if (node.position !== "left" && node.position !== "right") return false;
    if (typeof node.data !== "string" || !SHA256_RE.test(node.data)) return false;
    const sibling = Buffer.from(node.data, "hex");
    const pair =
      Buffer.compare(current, sibling) <= 0
        ? Buffer.concat([current, sibling])
        : Buffer.concat([sibling, current]);
    current = createHash("sha256").update(pair).digest();
  }
  return current.toString("hex") === expectedRootHex;
}

function verifyEd25519Hex(messageUtf8, signatureHex, publicKeyHex) {
  if (!ED25519_SIG_RE.test(signatureHex) || !ED25519_SPKI_HEX_RE.test(publicKeyHex)) {
    return false;
  }
  try {
    const pubKey = createPublicKey({
      key: Buffer.from(publicKeyHex, "hex"),
      format: "der",
      type: "spki",
    });
    return verify(null, Buffer.from(messageUtf8, "utf8"), pubKey, Buffer.from(signatureHex, "hex"));
  } catch {
    return false;
  }
}

function validateStructure(doc) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return false;
  const requiredTop = [
    "schema",
    "issuer",
    "notary",
    "action",
    "manifest",
    "merkleRoot",
    "merkleProof",
    "anchor",
    "passportSignature",
  ];
  const topKeys = Object.keys(doc);
  if (topKeys.length !== requiredTop.length || !requiredTop.every((k) => k in doc)) {
    return false;
  }
  if (doc.schema !== "machine-transaction-passport/v1") return false;
  if (typeof doc.issuer !== "string" || doc.issuer.length === 0) return false;

  const { notary, action, manifest, merkleRoot, merkleProof, anchor, passportSignature } = doc;
  if (!notary || typeof notary.keyId !== "string" || !ED25519_SPKI_HEX_RE.test(notary.publicKeyHex)) {
    return false;
  }
  if (
    !action ||
    !UUID_RE.test(action.id) ||
    !VALID_ACTION_STATUSES.has(action.status) ||
    typeof action.capabilityId !== "string" ||
    action.capabilityId.length === 0 ||
    typeof action.executionMode !== "string" ||
    typeof action.createdAt !== "string" ||
    Number.isNaN(Date.parse(action.createdAt))
  ) {
    return false;
  }
  if (
    !manifest ||
    !UUID_RE.test(manifest.id) ||
    !SHA256_RE.test(manifest.contentSha256) ||
    !SHA256_RE.test(manifest.manifestHashSha256) ||
    !manifest.signer ||
    typeof manifest.signer.keyId !== "string" ||
    !ED25519_SPKI_HEX_RE.test(manifest.signer.publicKeyHex) ||
    !ED25519_SIG_RE.test(manifest.ed25519Signature)
  ) {
    return false;
  }
  if (!SHA256_RE.test(merkleRoot) || !Array.isArray(merkleProof)) return false;
  if (!anchor || !VALID_ANCHOR_STATUSES.has(anchor.status)) return false;
  if (anchor.logId !== null && (typeof anchor.logId !== "string" || anchor.logId.length === 0)) {
    return false;
  }
  if (
    anchor.trustedTimestampIso !== null &&
    (typeof anchor.trustedTimestampIso !== "string" || Number.isNaN(Date.parse(anchor.trustedTimestampIso)))
  ) {
    return false;
  }
  if (!ED25519_SIG_RE.test(passportSignature)) return false;
  return true;
}

export function verifyPassportOffline(passportDoc, pinnedPublicKeyPem) {
  const pinnedKeyObj = createPublicKey(pinnedPublicKeyPem);
  const pinnedPublicKeyHex = pinnedKeyObj.export({ format: "der", type: "spki" }).toString("hex");

  const structureValid = validateStructure(passportDoc);
  if (!structureValid) {
    return {
      verdict: "INVALID",
      valid: false,
      checks: { structureValid: false },
    };
  }

  const { passportSignature, ...claims } = passportDoc;
  const { notary, manifest, merkleRoot, merkleProof, anchor } = claims;

  const claimsDigest = hashCanonicalJson(claims);
  const checks = {
    structureValid: true,
    pinnedKeyMatch:
      notary.publicKeyHex === pinnedPublicKeyHex &&
      manifest.signer.publicKeyHex === pinnedPublicKeyHex,
    passportSignature: verifyEd25519Hex(claimsDigest, passportSignature, pinnedPublicKeyHex),
    manifestSignature: verifyEd25519Hex(
      manifest.manifestHashSha256,
      manifest.ed25519Signature,
      pinnedPublicKeyHex,
    ),
    merkleProof: verifySortedPairMerkleProof(manifest.manifestHashSha256, merkleProof, merkleRoot),
    anchorConsistent:
      anchor.status === "anchored"
        ? typeof anchor.logId === "string" && anchor.logId.length > 0 && !anchor.logId.startsWith("dryrun_")
        : anchor.logId === null,
  };

  const valid = Object.values(checks).every(Boolean);
  return {
    verdict: valid ? "VALID" : "INVALID",
    valid,
    checks,
  };
}

// CLI Entrypoint
const [, , passportPath, publicKeyPath] = process.argv;
if (passportPath && publicKeyPath) {
  try {
    const doc = JSON.parse(readFileSync(passportPath, "utf8"));
    const pem = readFileSync(publicKeyPath, "utf8");
    const result = verifyPassportOffline(doc, pem);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  } catch (err) {
    console.log(
      JSON.stringify(
        {
          verdict: "INVALID",
          valid: false,
          error: err instanceof Error ? err.message : "VERIFICATION_ERROR",
        },
        null,
        2,
      ),
    );
    process.exit(1);
  }
} else if (process.argv[1] && process.argv[1].endsWith("verify-passport.mjs")) {
  console.error("Usage: node verifier/verify-passport.mjs <passport.json> <pinned-public-key.pem>");
  process.exit(2);
}
