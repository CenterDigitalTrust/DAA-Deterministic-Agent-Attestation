import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  hashCanonicalJson,
  verifyPassportOffline,
  verifySortedPairMerkleProof,
} from "../verifier/verify-passport.mjs";

const validPassport = JSON.parse(readFileSync("examples/valid-passport.json", "utf8"));
const tamperedPassport = JSON.parse(readFileSync("examples/tampered-passport.json", "utf8"));
const pinnedPem = readFileSync("examples/test-public-key.pem", "utf8");
const testVectors = JSON.parse(readFileSync("spec/test-vectors.json", "utf8"));

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function makeSignedPassport(mutator) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const pubPem = publicKey.export({ format: "pem", type: "spki" }).toString();
  const pubHex = publicKey.export({ format: "der", type: "spki" }).toString("hex");
  const keyRef = { keyId: "red-team-ephemeral-v1", publicKeyHex: pubHex };

  const contentSha256 = createHash("sha256").update("sample-action-payload").digest("hex");
  const manifestHashSha256 = createHash("sha256").update(`manifest:${contentSha256}`).digest("hex");
  const sibling = createHash("sha256").update("batch-sibling").digest("hex");
  const a = Buffer.from(manifestHashSha256, "hex");
  const b = Buffer.from(sibling, "hex");
  const pair = Buffer.compare(a, b) <= 0 ? Buffer.concat([a, b]) : Buffer.concat([b, a]);
  const merkleRoot = createHash("sha256").update(pair).digest("hex");

  const claims = {
    schema: "machine-transaction-passport/v1",
    issuer: "https://centerfordigitaltrust.org/daa/v1",
    notary: keyRef,
    action: {
      id: "3fa85f64-5717-4562-b3fc-2c963f66afa6",
      status: "ATTESTED",
      capabilityId: "oversight_check",
      executionMode: "single_invocation",
      createdAt: "2026-12-25T07:00:00.000Z",
    },
    manifest: {
      id: "7c9e6679-7425-40de-944b-e07fc1f90ae7",
      contentSha256,
      manifestHashSha256,
      signer: keyRef,
      ed25519Signature: sign(null, Buffer.from(manifestHashSha256, "utf8"), privateKey).toString("hex"),
    },
    merkleRoot,
    merkleProof: [{ position: "right", data: sibling }],
    anchor: {
      status: "anchored",
      logId: "transparency-log-20261225-001",
      trustedTimestampIso: "2026-12-25T07:00:02.000Z",
    },
  };

  if (mutator) mutator(claims, privateKey);
  const passportSignature = sign(null, Buffer.from(hashCanonicalJson(claims), "utf8"), privateKey).toString("hex");
  return { passport: { ...claims, passportSignature }, pubPem };
}

test("1. Reference valid passport verifies as VALID", () => {
  const res = verifyPassportOffline(validPassport, pinnedPem);
  assert.equal(res.verdict, "VALID");
  assert.equal(res.valid, true);
  assert.equal(Object.values(res.checks).every(Boolean), true);
});

test("2. 1-byte tamper in contentSha256 is rejected as INVALID", () => {
  const res = verifyPassportOffline(tamperedPassport, pinnedPem);
  assert.equal(res.verdict, "INVALID");
  assert.equal(res.valid, false);
  assert.equal(res.checks.passportSignature, false);
});

test("3. Red-Team: Self-signed key substitution attack fails pinnedKeyMatch", () => {
  const { passport: attackerForged } = makeSignedPassport();
  // Attacker's passport is self-consistent with attacker's own key,
  // but must fail when verified against the auditor's pinned public key.
  const res = verifyPassportOffline(attackerForged, pinnedPem);
  assert.equal(res.verdict, "INVALID");
  assert.equal(res.valid, false);
  assert.equal(res.checks.pinnedKeyMatch, false);
  assert.equal(res.checks.passportSignature, false);
});

test("4. Red-Team: Merkle batch forgery fails merkleProof even with valid outer signature", () => {
  const { passport, pubPem } = makeSignedPassport((claims) => {
    const orig = claims.merkleProof[0].data;
    claims.merkleProof[0].data = (orig[0] === "0" ? "1" : "0") + orig.slice(1);
  });
  const res = verifyPassportOffline(passport, pubPem);
  assert.equal(res.verdict, "INVALID");
  assert.equal(res.checks.passportSignature, true);
  assert.equal(res.checks.merkleProof, false);
});

test("5. Red-Team: Corrupted inner manifest signature fails manifestSignature", () => {
  const { passport, pubPem } = makeSignedPassport((claims) => {
    const sig = claims.manifest.ed25519Signature;
    claims.manifest.ed25519Signature = (sig[0] === "a" ? "b" : "a") + sig.slice(1);
  });
  const res = verifyPassportOffline(passport, pubPem);
  assert.equal(res.verdict, "INVALID");
  assert.equal(res.checks.passportSignature, true);
  assert.equal(res.checks.manifestSignature, false);
});

test("6. Red-Team: Simulated anchor spoofing (dryrun_ logId with anchored status) is rejected", () => {
  const { passport: spoofedDryrun, pubPem } = makeSignedPassport((claims) => {
    claims.anchor.status = "anchored";
    claims.anchor.logId = "dryrun_fake_batch_001";
  });
  const res1 = verifyPassportOffline(spoofedDryrun, pubPem);
  assert.equal(res1.verdict, "INVALID");
  assert.equal(res1.checks.anchorConsistent, false);

  const { passport: spoofedNull, pubPem: pubPem2 } = makeSignedPassport((claims) => {
    claims.anchor.status = "anchored";
    claims.anchor.logId = null;
  });
  const res2 = verifyPassportOffline(spoofedNull, pubPem2);
  assert.equal(res2.verdict, "INVALID");
  assert.equal(res2.checks.anchorConsistent, false);
});

test("7. Red-Team: Zero-Disclosure schema enforcement rejects unexpected extra fields", () => {
  const leaked = clone(validPassport);
  leaked.rawPromptPayload = "confidential user input that must never be exported";
  const res = verifyPassportOffline(leaked, pinnedPem);
  assert.equal(res.verdict, "INVALID");
  assert.equal(res.checks.structureValid, false);
});

test("8. Cross-language spec/test-vectors.json canonicalization and Merkle proofs match exactly", () => {
  const cv = testVectors.canonicalJsonVector;
  assert.equal(hashCanonicalJson(cv.inputA), cv.expectedSha256);
  assert.equal(hashCanonicalJson(cv.inputBReorderedWithNegZero), cv.expectedSha256);

  const mv = testVectors.sortedPairMerkleVector;
  assert.equal(
    verifySortedPairMerkleProof(mv.targetLeaf, mv.proofForTargetLeaf, mv.expectedMerkleRoot),
    true,
  );
  // Flipping 1 nibble in target leaf must fail Merkle verification
  const badLeaf = (mv.targetLeaf[0] === "f" ? "e" : "f") + mv.targetLeaf.slice(1);
  assert.equal(
    verifySortedPairMerkleProof(badLeaf, mv.proofForTargetLeaf, mv.expectedMerkleRoot),
    false,
  );
});
