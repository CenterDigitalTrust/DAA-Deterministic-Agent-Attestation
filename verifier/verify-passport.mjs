#!/usr/bin/env node
/**
 * DAA: Deterministic Agent Attestation — Hardened Offline Verifier
 * Zero external dependencies (Node.js standard library only; Node 18, 20, 22).
 *
 * Breaking change from initial v1 draft:
 * - Runtime-bound manifestHashSha256 recomputed over canonical JSON of action + manifest fields
 * - Domain-separated signatures ("daa:v1:manifest:", "daa:v1:passport:", "daa:v1:checkpoint:")
 * - Distinct pinned Ed25519 keys for signer, notary, and transparency log
 * - RFC 6962 / RFC 9162 ordered Merkle inclusion proofs (0x00 || leaf, 0x01 || left || right)
 *   verified against leafIndex and treeSize (no pair sorting, no `position` field)
 * - Signed anchor checkpoint required for status="anchored" (matching rootHash AND treeSize)
 * - Strict nested schema validation forbidding unknown properties everywhere
 *
 * CLI Usage:
 *   node verifier/verify-passport.mjs <passport.json> \
 *     --signer <signer-public.pem> \
 *     --notary <notary-public.pem> \
 *     [--log <log-public.pem>] \
 *     [--require-anchor | --allow-unanchored]
 *
 * Default anchor policy: --require-anchor is enabled by default (fail-closed).
 * Unanchored passports (simulated/pending/failed) return INVALID unless --allow-unanchored is set.
 */

import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const DOMAIN_MANIFEST = "daa:v1:manifest:";
export const DOMAIN_PASSPORT = "daa:v1:passport:";
export const DOMAIN_CHECKPOINT = "daa:v1:checkpoint:";

const SHA256_RE = /^[a-f0-9]{64}$/;
const ED25519_SIG_RE = /^[a-f0-9]{128}$/;
const ED25519_SPKI_HEX_RE = /^302a300506032b6570032100[a-f0-9]{64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RFC3339_DATETIME_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|([+-])(\d{2}):(\d{2}))$/;

const VALID_ANCHOR_STATUSES = new Set(["simulated", "anchored", "pending", "failed"]);
const VALID_ACTION_STATUSES = new Set(["ATTESTED", "VERIFIED", "RECORDED"]);

const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);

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

/**
 * Produces deterministic canonical JSON string with lexicographically sorted keys and -0 -> 0 normalization.
 */
export function canonicalJson(value) {
  return JSON.stringify(sortJsonValue(value));
}

/**
 * Computes lowercase SHA-256 hex over canonicalized JSON.
 */
export function hashCanonicalJson(value) {
  return createHash("sha256").update(canonicalJson(value), "utf8").digest("hex");
}

/**
 * Computes a salted content commitment: SHA-256(32-byte salt || content).
 * The 32-byte salt must remain strictly inside the private execution environment.
 */
export function hashContentSalted(content, explicitSalt) {
  const salt = explicitSalt !== undefined ? Buffer.from(explicitSalt) : randomBytes(32);
  if (salt.length !== 32) {
    throw new Error("Salt must be exactly 32 bytes");
  }
  const contentBuf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), "utf8");
  const contentSha256 = createHash("sha256")
    .update(Buffer.concat([salt, contentBuf]))
    .digest("hex");
  return {
    contentSha256,
    saltHex: salt.toString("hex"),
  };
}

/**
 * Recomputes the runtime-bound manifestHashSha256 as SHA-256 of canonical JSON over:
 *   manifest.id, manifest.contentSha256, action.id, action.capabilityId,
 *   action.executionMode, action.createdAt, and action.status.
 *
 * `action.status` is assigned by the runtime at action capture time and bound into the
 * manifest hash so neither a notary nor any intermediary can mutate action fields or
 * contentSha256 after runtime signing.
 */
export function computeManifestHash({ action, manifest }) {
  return hashCanonicalJson({
    action: {
      capabilityId: action.capabilityId,
      createdAt: action.createdAt,
      executionMode: action.executionMode,
      id: action.id,
      status: action.status,
    },
    manifest: {
      contentSha256: manifest.contentSha256,
      id: manifest.id,
    },
  });
}

/**
 * RFC 6962 / RFC 9162 domain-separated Merkle leaf digest: SHA-256(0x00 || manifestHashBytes).
 */
export function hashMerkleLeaf(manifestHashHex) {
  if (typeof manifestHashHex !== "string" || !SHA256_RE.test(manifestHashHex)) {
    throw new Error("Invalid 64-char lowercase hex manifestHash");
  }
  return createHash("sha256")
    .update(Buffer.concat([LEAF_PREFIX, Buffer.from(manifestHashHex, "hex")]))
    .digest();
}

/**
 * RFC 6962 / RFC 9162 ordered internal Merkle node digest:
 * SHA-256(0x01 || left || right). Order is strictly preserved (never sorted).
 */
export function hashMerkleNode(leftBuf, rightBuf) {
  if (
    !Buffer.isBuffer(leftBuf) ||
    !Buffer.isBuffer(rightBuf) ||
    leftBuf.length !== 32 ||
    rightBuf.length !== 32
  ) {
    throw new Error("Merkle node inputs must be 32-byte Buffers");
  }
  return createHash("sha256")
    .update(Buffer.concat([NODE_PREFIX, leftBuf, rightBuf]))
    .digest();
}

/**
 * Verifies an RFC 6962 / RFC 9162 Section 2.1.3.2 Merkle inclusion proof using
 * leafIndex, treeSize, and strict left/right child ordering (no pair sorting).
 */
export function verifyMerkleProof(manifestHashHex, leafIndex, treeSize, proof, expectedRootHex) {
  if (
    !SHA256_RE.test(manifestHashHex) ||
    !SHA256_RE.test(expectedRootHex) ||
    !Array.isArray(proof) ||
    proof.length > 64 ||
    !Number.isSafeInteger(treeSize) ||
    treeSize < 1 ||
    !Number.isSafeInteger(leafIndex) ||
    leafIndex < 0 ||
    leafIndex >= treeSize
  ) {
    return false;
  }

  let fn = BigInt(leafIndex);
  let sn = BigInt(treeSize - 1);
  let r = hashMerkleLeaf(manifestHashHex);

  for (const siblingHex of proof) {
    if (sn === 0n) {
      // Proof contains more sibling digests than valid for (leafIndex, treeSize)
      return false;
    }
    if (typeof siblingHex !== "string" || !SHA256_RE.test(siblingHex)) {
      return false;
    }
    const p = Buffer.from(siblingHex, "hex");
    if ((fn & 1n) === 1n || fn === sn) {
      // p is the LEFT sibling
      r = hashMerkleNode(p, r);
      while ((fn & 1n) === 0n && fn !== 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      // p is the RIGHT sibling
      r = hashMerkleNode(r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }

  return sn === 0n && r.toString("hex") === expectedRootHex;
}

function isPlainObjectWithExactKeys(obj, expectedKeys) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return false;
  const keys = Object.keys(obj);
  if (keys.length !== expectedKeys.length) return false;
  return expectedKeys.every((k) => Object.prototype.hasOwnProperty.call(obj, k));
}

function isBoundedString(val, minLen, maxLen) {
  return typeof val === "string" && val.length >= minLen && val.length <= maxLen;
}

function isValidUri(val, maxLen = 256) {
  if (!isBoundedString(val, 1, maxLen)) return false;
  try {
    const parsed = new URL(val);
    return parsed.protocol.length >= 2;
  } catch {
    return false;
  }
}

function isValidIsoDateTime(val) {
  if (typeof val !== "string") return false;
  const m = RFC3339_DATETIME_RE.exec(val);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return false;
  const maxDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (day < 1 || day > maxDay) return false;
  if (m[7] !== "Z") {
    const tzHour = Number(m[9]);
    const tzMin = Number(m[10]);
    if (tzHour > 23 || tzMin > 59) return false;
  }
  return !Number.isNaN(Date.parse(val));
}

function isValidKeyRef(ref) {
  if (!isPlainObjectWithExactKeys(ref, ["keyId", "publicKeyHex"])) return false;
  return isBoundedString(ref.keyId, 1, 256) && ED25519_SPKI_HEX_RE.test(ref.publicKeyHex);
}

function isValidCheckpoint(cp) {
  if (
    !isPlainObjectWithExactKeys(cp, [
      "logId",
      "treeSize",
      "rootHash",
      "timestamp",
      "logKeyId",
      "logPublicKeyHex",
      "signature",
    ])
  ) {
    return false;
  }
  return (
    isBoundedString(cp.logId, 1, 160) &&
    Number.isSafeInteger(cp.treeSize) &&
    cp.treeSize >= 1 &&
    SHA256_RE.test(cp.rootHash) &&
    isValidIsoDateTime(cp.timestamp) &&
    isBoundedString(cp.logKeyId, 1, 256) &&
    ED25519_SPKI_HEX_RE.test(cp.logPublicKeyHex) &&
    ED25519_SIG_RE.test(cp.signature)
  );
}

/**
 * Validates every object, nested object, allowed key set, string bound, URI, UUID,
 * leafIndex/treeSize bounds, and RFC 3339 date-time against spec/passport-v1.schema.json.
 * Rejects any unknown field anywhere in the tree.
 */
export function validatePassportStructure(doc) {
  if (
    !isPlainObjectWithExactKeys(doc, [
      "schema",
      "issuer",
      "notary",
      "action",
      "manifest",
      "leafIndex",
      "treeSize",
      "merkleRoot",
      "merkleProof",
      "anchor",
      "passportSignature",
    ])
  ) {
    return false;
  }

  if (doc.schema !== "machine-transaction-passport/v1") return false;
  if (!isValidUri(doc.issuer, 256)) return false;
  if (!isValidKeyRef(doc.notary)) return false;

  const { action, manifest, leafIndex, treeSize, merkleRoot, merkleProof, anchor, passportSignature } =
    doc;

  if (
    !isPlainObjectWithExactKeys(action, [
      "id",
      "status",
      "capabilityId",
      "executionMode",
      "createdAt",
    ])
  ) {
    return false;
  }
  if (
    !UUID_RE.test(action.id) ||
    !VALID_ACTION_STATUSES.has(action.status) ||
    !isBoundedString(action.capabilityId, 1, 128) ||
    !isBoundedString(action.executionMode, 1, 64) ||
    !isValidIsoDateTime(action.createdAt)
  ) {
    return false;
  }

  if (
    !isPlainObjectWithExactKeys(manifest, [
      "id",
      "contentSha256",
      "manifestHashSha256",
      "signer",
      "ed25519Signature",
    ])
  ) {
    return false;
  }
  if (
    !UUID_RE.test(manifest.id) ||
    !SHA256_RE.test(manifest.contentSha256) ||
    !SHA256_RE.test(manifest.manifestHashSha256) ||
    !isValidKeyRef(manifest.signer) ||
    !ED25519_SIG_RE.test(manifest.ed25519Signature)
  ) {
    return false;
  }

  if (!Number.isSafeInteger(treeSize) || treeSize < 1) return false;
  if (!Number.isSafeInteger(leafIndex) || leafIndex < 0 || leafIndex >= treeSize) return false;

  if (!SHA256_RE.test(merkleRoot)) return false;
  if (!Array.isArray(merkleProof) || merkleProof.length > 64) return false;
  for (const sibling of merkleProof) {
    if (typeof sibling !== "string" || !SHA256_RE.test(sibling)) return false;
  }

  if (!isPlainObjectWithExactKeys(anchor, ["status", "checkpoint"])) return false;
  if (!VALID_ANCHOR_STATUSES.has(anchor.status)) return false;
  if (anchor.status === "anchored") {
    if (!isValidCheckpoint(anchor.checkpoint)) return false;
  } else {
    if (anchor.checkpoint !== null) return false;
  }

  if (!ED25519_SIG_RE.test(passportSignature)) return false;
  return true;
}

function exportSpkiHexFromPem(pem) {
  const keyObj = createPublicKey(pem);
  const hex = keyObj.export({ format: "der", type: "spki" }).toString("hex");
  if (!ED25519_SPKI_HEX_RE.test(hex)) {
    throw new Error("Pinned key must be an Ed25519 SPKI public key");
  }
  return hex;
}

function verifyEd25519Hex(prefixedMessageUtf8, signatureHex, publicKeyHex) {
  if (!ED25519_SIG_RE.test(signatureHex) || !ED25519_SPKI_HEX_RE.test(publicKeyHex)) {
    return false;
  }
  try {
    const pubKey = createPublicKey({
      key: Buffer.from(publicKeyHex, "hex"),
      format: "der",
      type: "spki",
    });
    return verify(
      null,
      Buffer.from(prefixedMessageUtf8, "utf8"),
      pubKey,
      Buffer.from(signatureHex, "hex"),
    );
  } catch {
    return false;
  }
}

/**
 * Offline verification of a machine-transaction-passport/v1 artifact against pinned Ed25519 public keys.
 *
 * By default (`requireAnchor: true`), verification fails closed (INVALID) unless a signed
 * transparency-log checkpoint is present and cryptographically verified (`anchorVerified: true`).
 * Pass `{ requireAnchor: false }` explicitly to allow valid unanchored passports.
 *
 * @param {unknown} passportDoc
 * @param {{ signerPublicKeyPem: string, notaryPublicKeyPem: string, logPublicKeyPem?: string, requireAnchor?: boolean }} pinnedKeys
 * @param {{ requireAnchor?: boolean }} [options]
 */
export function verifyPassportOffline(passportDoc, pinnedKeys, options = {}) {
  const requireAnchor = options?.requireAnchor ?? pinnedKeys?.requireAnchor ?? true;

  if (!pinnedKeys || typeof pinnedKeys !== "object") {
    return {
      verdict: "INVALID",
      valid: false,
      anchorVerified: false,
      checks: { pinnedKeysProvided: false },
    };
  }

  let signerHex;
  let notaryHex;
  let logHex = null;
  try {
    signerHex = exportSpkiHexFromPem(pinnedKeys.signerPublicKeyPem);
    notaryHex = exportSpkiHexFromPem(pinnedKeys.notaryPublicKeyPem);
    if (pinnedKeys.logPublicKeyPem) {
      logHex = exportSpkiHexFromPem(pinnedKeys.logPublicKeyPem);
    }
  } catch {
    return {
      verdict: "INVALID",
      valid: false,
      anchorVerified: false,
      checks: { pinnedKeysValid: false },
    };
  }

  const structureValid = validatePassportStructure(passportDoc);
  if (!structureValid) {
    return {
      verdict: "INVALID",
      valid: false,
      anchorVerified: false,
      checks: { structureValid: false },
    };
  }

  const { passportSignature, ...claims } = passportDoc;
  const { notary, action, manifest, leafIndex, treeSize, merkleRoot, merkleProof, anchor } = claims;

  const distinctKeys =
    signerHex !== notaryHex &&
    (logHex === null || (logHex !== signerHex && logHex !== notaryHex));

  const pinnedKeyMatch =
    manifest.signer.publicKeyHex === signerHex && notary.publicKeyHex === notaryHex;

  const expectedManifestHash = computeManifestHash({ action, manifest });
  const manifestHashMatch = manifest.manifestHashSha256 === expectedManifestHash;

  const claimsDigest = hashCanonicalJson(claims);
  const passportSigOk = verifyEd25519Hex(
    `${DOMAIN_PASSPORT}${claimsDigest}`,
    passportSignature,
    notaryHex,
  );
  const manifestSigOk = verifyEd25519Hex(
    `${DOMAIN_MANIFEST}${manifest.manifestHashSha256}`,
    manifest.ed25519Signature,
    signerHex,
  );
  const merkleOk = verifyMerkleProof(
    manifest.manifestHashSha256,
    leafIndex,
    treeSize,
    merkleProof,
    merkleRoot,
  );

  let anchorConsistent = false;
  let anchorVerified = false;

  if (anchor.status === "anchored") {
    const cp = anchor.checkpoint;
    if (cp && logHex !== null) {
      const { signature: cpSig, ...cpBody } = cp;
      const cpDigest = hashCanonicalJson(cpBody);
      const cpKeyMatches = cp.logPublicKeyHex === logHex;
      const cpRootMatches = cp.rootHash === merkleRoot;
      const cpTreeSizeMatches = cp.treeSize === treeSize;
      const cpSigValid = verifyEd25519Hex(`${DOMAIN_CHECKPOINT}${cpDigest}`, cpSig, logHex);
      anchorConsistent = cpKeyMatches && cpRootMatches && cpTreeSizeMatches && cpSigValid;
      anchorVerified = anchorConsistent;
    } else {
      anchorConsistent = false;
      anchorVerified = false;
    }
  } else {
    anchorConsistent = anchor.checkpoint === null;
    anchorVerified = false;
  }

  const anchorRequiredSatisfied = requireAnchor ? anchorVerified : true;

  const checks = {
    structureValid: true,
    distinctKeys,
    pinnedKeyMatch,
    manifestHashMatch,
    passportSignature: passportSigOk,
    manifestSignature: manifestSigOk,
    merkleProof: merkleOk,
    anchorConsistent,
    anchorRequiredSatisfied,
  };

  const valid = Object.values(checks).every(Boolean);
  return {
    verdict: valid ? "VALID" : "INVALID",
    valid,
    anchorVerified: valid && anchorVerified,
    checks,
  };
}

function parseCliArgs(argv) {
  const args = argv.slice(2);
  let passportPath = null;
  let signerPath = null;
  let notaryPath = null;
  let logPath = null;
  let explicitRequireAnchor = false;
  let explicitAllowUnanchored = false;

  for (let i = 0; i < args.length; i++) {
    const tok = args[i];
    if (tok === "--signer") signerPath = args[++i];
    else if (tok === "--notary") notaryPath = args[++i];
    else if (tok === "--log") logPath = args[++i];
    else if (tok === "--require-anchor") explicitRequireAnchor = true;
    else if (tok === "--allow-unanchored") explicitAllowUnanchored = true;
    else if (!tok.startsWith("--") && !passportPath) passportPath = tok;
  }
  return {
    passportPath,
    signerPath,
    notaryPath,
    logPath,
    explicitRequireAnchor,
    explicitAllowUnanchored,
    requireAnchor: !explicitAllowUnanchored,
  };
}

const isDirectRun =
  process.argv[1] &&
  fileURLToPath(import.meta.url).toLowerCase() === resolve(process.argv[1]).toLowerCase();

if (isDirectRun) {
  const {
    passportPath,
    signerPath,
    notaryPath,
    logPath,
    explicitRequireAnchor,
    explicitAllowUnanchored,
    requireAnchor,
  } = parseCliArgs(process.argv);

  if (explicitRequireAnchor && explicitAllowUnanchored) {
    console.error("Error: --require-anchor and --allow-unanchored cannot be used together.");
    process.exit(2);
  }
  if (!passportPath || !signerPath || !notaryPath) {
    console.error(
      "Usage: node verifier/verify-passport.mjs <passport.json> --signer <signer.pem> --notary <notary.pem> [--log <log.pem>] [--require-anchor | --allow-unanchored]",
    );
    process.exit(2);
  }
  try {
    const doc = JSON.parse(readFileSync(passportPath, "utf8"));
    const result = verifyPassportOffline(
      doc,
      {
        signerPublicKeyPem: readFileSync(signerPath, "utf8"),
        notaryPublicKeyPem: readFileSync(notaryPath, "utf8"),
        logPublicKeyPem: logPath ? readFileSync(logPath, "utf8") : undefined,
      },
      { requireAnchor },
    );
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  } catch (err) {
    console.log(
      JSON.stringify(
        {
          verdict: "INVALID",
          valid: false,
          anchorVerified: false,
          error: err instanceof Error ? err.message : "VERIFICATION_ERROR",
        },
        null,
        2,
      ),
    );
    process.exit(1);
  }
}
