import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import { join } from "node:path";
import test from "node:test";
import * as verifier from "../verifier/verify-passport.mjs";

const { verifyPassportOffline } = verifier;

function genKey() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKey,
    pubPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    pubHex: publicKey.export({ format: "der", type: "spki" }).toString("hex"),
  };
}

function rfcLeafHash(manifestHashHex) {
  return createHash("sha256")
    .update(Buffer.concat([Buffer.from([0x00]), Buffer.from(manifestHashHex, "hex")]))
    .digest();
}

function rfcNodeHash(leftBuf, rightBuf) {
  return createHash("sha256")
    .update(Buffer.concat([Buffer.from([0x01]), leftBuf, rightBuf]))
    .digest();
}

function largestPow2LessThan(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function rfcMth(leafBufs) {
  const n = leafBufs.length;
  if (n === 1) return leafBufs[0];
  const k = largestPow2LessThan(n);
  return rfcNodeHash(rfcMth(leafBufs.slice(0, k)), rfcMth(leafBufs.slice(k)));
}

function rfcPath(index, leafBufs) {
  const n = leafBufs.length;
  if (n === 1) return [];
  const k = largestPow2LessThan(n);
  if (index < k) {
    return [...rfcPath(index, leafBufs.slice(0, k)), rfcMth(leafBufs.slice(k)).toString("hex")];
  }
  return [
    ...rfcPath(index - k, leafBufs.slice(k)),
    rfcMth(leafBufs.slice(0, k)).toString("hex"),
  ];
}

function expectedManifestHash(action, manifestId, contentSha256) {
  return verifier.hashCanonicalJson({
    action: {
      capabilityId: action.capabilityId,
      createdAt: action.createdAt,
      executionMode: action.executionMode,
      id: action.id,
      status: action.status,
    },
    manifest: {
      contentSha256,
      id: manifestId,
    },
  });
}

function buildHardenedPassport(opts = {}) {
  const signer = opts.signer ?? genKey();
  const notary = opts.notary ?? genKey();
  const log = opts.log ?? genKey();
  const status = opts.anchorStatus ?? "anchored";
  const treeSize = opts.treeSize ?? 3;
  const leafIndex = opts.leafIndex ?? 1;

  const action = {
    id: "3fa85f64-5717-4562-b3fc-2c963f66afa6",
    status: "ATTESTED",
    capabilityId: "deterministic_json_validation",
    executionMode: "single_invocation",
    createdAt: "2026-12-25T07:00:00.000Z",
    ...(opts.actionOverrides ?? {}),
  };
  const manifestId = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
  const salt = randomBytes(32);
  const contentSha256 = createHash("sha256")
    .update(Buffer.concat([salt, Buffer.from("confidential-agent-output", "utf8")]))
    .digest("hex");
  const manifestHashSha256 = expectedManifestHash(action, manifestId, contentSha256);

  const leafBufs = [];
  for (let i = 0; i < treeSize; i++) {
    if (i === leafIndex) {
      leafBufs.push(rfcLeafHash(manifestHashSha256));
    } else {
      const sibManifest = createHash("sha256").update(`sibling-manifest-${i}`, "utf8").digest("hex");
      leafBufs.push(rfcLeafHash(sibManifest));
    }
  }
  const merkleRoot = rfcMth(leafBufs).toString("hex");
  const merkleProof = rfcPath(leafIndex, leafBufs);

  let checkpoint = null;
  if (status === "anchored") {
    const cpBody = {
      logId: "test-transparency-log-v1",
      treeSize,
      rootHash: merkleRoot,
      timestamp: "2026-12-25T07:00:05.000Z",
      logKeyId: "daa-log-ed25519-v1",
      logPublicKeyHex: log.pubHex,
    };
    const cpDigest = verifier.hashCanonicalJson(cpBody);
    const cpSig = sign(
      null,
      Buffer.from(`daa:v1:checkpoint:${cpDigest}`, "utf8"),
      log.privateKey,
    ).toString("hex");
    checkpoint = { ...cpBody, signature: cpSig };
  }

  const claims = {
    schema: "machine-transaction-passport/v1",
    issuer: "https://centerfordigitaltrust.org/daa/v1",
    notary: { keyId: "daa-notary-ed25519-v1", publicKeyHex: notary.pubHex },
    action,
    manifest: {
      id: manifestId,
      contentSha256,
      manifestHashSha256,
      signer: { keyId: "daa-signer-ed25519-v1", publicKeyHex: signer.pubHex },
      ed25519Signature: sign(
        null,
        Buffer.from(`daa:v1:manifest:${manifestHashSha256}`, "utf8"),
        signer.privateKey,
      ).toString("hex"),
    },
    leafIndex,
    treeSize,
    merkleRoot,
    merkleProof,
    anchor: {
      status,
      checkpoint,
    },
  };

  if (opts.mutateClaims) opts.mutateClaims(claims, { signer, notary, log });
  const passportSignature = sign(
    null,
    Buffer.from(`daa:v1:passport:${verifier.hashCanonicalJson(claims)}`, "utf8"),
    notary.privateKey,
  ).toString("hex");

  return {
    passport: { ...claims, passportSignature },
    keys: {
      signerPublicKeyPem: signer.pubPem,
      notaryPublicKeyPem: notary.pubPem,
      logPublicKeyPem: log.pubPem,
    },
    rawKeys: { signer, notary, log },
  };
}

test("1. Strict nested schema: action.prompt, manifest.email, and unknown nested fields are INVALID", () => {
  const { passport: p1, keys: k1 } = buildHardenedPassport({
    mutateClaims: (c) => {
      c.action.prompt = "secret prompt that must never pass";
    },
  });
  const r1 = verifyPassportOffline(p1, k1);
  assert.equal(r1.verdict, "INVALID");
  assert.equal(r1.checks.structureValid, false);

  const { passport: p2, keys: k2 } = buildHardenedPassport({
    mutateClaims: (c) => {
      c.manifest.email = "alice@example.org";
    },
  });
  const r2 = verifyPassportOffline(p2, k2);
  assert.equal(r2.verdict, "INVALID");
  assert.equal(r2.checks.structureValid, false);

  const { passport: p3, keys: k3 } = buildHardenedPassport({
    mutateClaims: (c) => {
      c.notary.extraField = "nope";
    },
  });
  assert.equal(verifyPassportOffline(p3, k3).checks.structureValid, false);

  const { passport: p4, keys: k4 } = buildHardenedPassport({
    mutateClaims: (c) => {
      c.manifest.signer.extraField = "nope";
    },
  });
  assert.equal(verifyPassportOffline(p4, k4).checks.structureValid, false);

  const { passport: p5, keys: k5 } = buildHardenedPassport({
    mutateClaims: (c) => {
      c.anchor.extraField = "nope";
    },
  });
  assert.equal(verifyPassportOffline(p5, k5).checks.structureValid, false);

  const { passport: p6, keys: k6 } = buildHardenedPassport({
    mutateClaims: (c) => {
      c.anchor.checkpoint.extraField = "nope";
    },
  });
  assert.equal(verifyPassportOffline(p6, k6).checks.structureValid, false);
});

test("2. Strict schema constraints: invalid issuer URI, oversized strings, and invalid RFC3339 dates return INVALID", () => {
  const { passport: badUri, keys: k1 } = buildHardenedPassport({
    mutateClaims: (c) => {
      c.issuer = "not-a-valid-uri";
    },
  });
  assert.equal(verifyPassportOffline(badUri, k1).checks.structureValid, false);

  const { passport: tooLongCap, keys: k2 } = buildHardenedPassport({
    mutateClaims: (c) => {
      c.action.capabilityId = "a".repeat(129);
    },
  });
  assert.equal(verifyPassportOffline(tooLongCap, k2).checks.structureValid, false);

  const { passport: badDate, keys: k3 } = buildHardenedPassport({
    mutateClaims: (c) => {
      c.action.createdAt = "2026-12-25";
    },
  });
  assert.equal(verifyPassportOffline(badDate, k3).checks.structureValid, false);

  const { passport: impossibleDate, keys: k4 } = buildHardenedPassport({
    mutateClaims: (c) => {
      c.action.createdAt = "2026-02-30T00:00:00Z";
    },
  });
  assert.equal(verifyPassportOffline(impossibleDate, k4).checks.structureValid, false);
});

test("3. Runtime-bound manifestHashSha256: notary tampering with capabilityId, contentSha256, or action fields and re-signing passport returns INVALID", () => {
  assert.equal(typeof verifier.computeManifestHash, "function");

  // Baseline valid passport must pass
  const base = buildHardenedPassport();
  const baseRes = verifyPassportOffline(base.passport, base.keys);
  assert.equal(baseRes.verdict, "VALID");
  assert.equal(baseRes.checks.manifestHashMatch, true);

  // Compromised notary alters action.capabilityId and re-signs passportSignature -> INVALID
  const tamperCap = buildHardenedPassport({
    mutateClaims: (c) => {
      c.action.capabilityId = "benign_readonly_lookup";
    },
  });
  const rCap = verifyPassportOffline(tamperCap.passport, tamperCap.keys);
  assert.equal(rCap.verdict, "INVALID");
  assert.equal(rCap.checks.passportSignature, true); // notary DID re-sign
  assert.equal(rCap.checks.manifestHashMatch, false); // runtime binding caught it

  // Compromised notary alters manifest.contentSha256 and re-signs passportSignature -> INVALID
  const tamperContent = buildHardenedPassport({
    mutateClaims: (c) => {
      const orig = c.manifest.contentSha256;
      c.manifest.contentSha256 = (orig[0] === "a" ? "b" : "a") + orig.slice(1);
    },
  });
  const rContent = verifyPassportOffline(tamperContent.passport, tamperContent.keys);
  assert.equal(rContent.verdict, "INVALID");
  assert.equal(rContent.checks.passportSignature, true);
  assert.equal(rContent.checks.manifestHashMatch, false);

  // Compromised notary alters action.status or action.createdAt and re-signs -> INVALID
  const tamperStatus = buildHardenedPassport({
    mutateClaims: (c) => {
      c.action.status = "VERIFIED";
    },
  });
  const rStatus = verifyPassportOffline(tamperStatus.passport, tamperStatus.keys);
  assert.equal(rStatus.verdict, "INVALID");
  assert.equal(rStatus.checks.manifestHashMatch, false);

  const tamperTime = buildHardenedPassport({
    mutateClaims: (c) => {
      c.action.createdAt = "2026-12-25T08:00:00.000Z";
    },
  });
  const rTime = verifyPassportOffline(tamperTime.passport, tamperTime.keys);
  assert.equal(rTime.verdict, "INVALID");
  assert.equal(rTime.checks.manifestHashMatch, false);

  // Even if compromised notary ALSO recomputes manifestHashSha256 to match altered capabilityId,
  // runtime's ed25519Signature over the old manifestHashSha256 fails -> INVALID
  const tamperBoth = buildHardenedPassport({
    mutateClaims: (c) => {
      c.action.capabilityId = "benign_readonly_lookup";
      c.manifest.manifestHashSha256 = verifier.computeManifestHash({
        action: c.action,
        manifest: c.manifest,
      });
    },
  });
  const rBoth = verifyPassportOffline(tamperBoth.passport, tamperBoth.keys);
  assert.equal(rBoth.verdict, "INVALID");
  assert.equal(rBoth.checks.manifestSignature, false);
});

test("4. Domain separation & distinct keys: same key is INVALID; manifest sig cannot substitute passport sig", () => {
  const shared = genKey();
  const sameKey = buildHardenedPassport({ signer: shared, notary: shared });
  const rSame = verifyPassportOffline(sameKey.passport, sameKey.keys);
  assert.equal(rSame.verdict, "INVALID");
  assert.equal(rSame.checks.distinctKeys, false);

  const sharedLog = genKey();
  const sameNotaryLog = buildHardenedPassport({ notary: sharedLog, log: sharedLog });
  assert.equal(verifyPassportOffline(sameNotaryLog.passport, sameNotaryLog.keys).checks.distinctKeys, false);

  const reused = buildHardenedPassport();
  const rReuse = verifyPassportOffline(
    { ...reused.passport, passportSignature: reused.passport.manifest.ed25519Signature },
    reused.keys,
  );
  assert.equal(rReuse.verdict, "INVALID");
  assert.equal(rReuse.checks.passportSignature, false);

  // Same key, same digest, wrong prefix ("daa:v1:manifest:" instead of "daa:v1:passport:")
  const crossDomain = buildHardenedPassport();
  const { passportSignature: _drop1, ...cdClaims } = crossDomain.passport;
  const wrongPrefixPassportSig = sign(
    null,
    Buffer.from(`daa:v1:manifest:${verifier.hashCanonicalJson(cdClaims)}`, "utf8"),
    crossDomain.rawKeys.notary.privateKey,
  ).toString("hex");
  assert.equal(
    verifyPassportOffline({ ...cdClaims, passportSignature: wrongPrefixPassportSig }, crossDomain.keys)
      .checks.passportSignature,
    false,
  );

  // Signer using wrong prefix ("daa:v1:passport:" instead of "daa:v1:manifest:")
  const wrongPrefixManifest = buildHardenedPassport({
    mutateClaims: (c, { signer }) => {
      c.manifest.ed25519Signature = sign(
        null,
        Buffer.from(`daa:v1:passport:${c.manifest.manifestHashSha256}`, "utf8"),
        signer.privateKey,
      ).toString("hex");
    },
  });
  assert.equal(
    verifyPassportOffline(wrongPrefixManifest.passport, wrongPrefixManifest.keys).checks.manifestSignature,
    false,
  );
});

test("5. RFC 6962 / RFC 9162 ordered Merkle inclusion proofs: leafIndex, treeSize, left/right order (no pair sorting), and boundary checks", () => {
  assert.equal(typeof verifier.hashMerkleLeaf, "function");
  assert.equal(typeof verifier.hashMerkleNode, "function");
  assert.equal(typeof verifier.verifyMerkleProof, "function");

  // Ordered node hashing: H(0x01 || A || B) !== H(0x01 || B || A)
  const bufA = createHash("sha256").update("left-node").digest();
  const bufB = createHash("sha256").update("right-node").digest();
  assert.notEqual(
    verifier.hashMerkleNode(bufA, bufB).toString("hex"),
    verifier.hashMerkleNode(bufB, bufA).toString("hex"),
  );

  // Exhaustive verification across treeSize 1..12 and every leafIndex 0..treeSize-1
  for (let treeSize = 1; treeSize <= 12; treeSize++) {
    const manifestHashes = Array.from({ length: treeSize }, (_, i) =>
      createHash("sha256").update(`rfc9162-tree-${treeSize}-leaf-${i}`).digest("hex"),
    );
    const leaves = manifestHashes.map((h) => rfcLeafHash(h));
    const rootHex = rfcMth(leaves).toString("hex");

    for (let leafIndex = 0; leafIndex < treeSize; leafIndex++) {
      const proof = rfcPath(leafIndex, leaves);
      assert.equal(
        verifier.verifyMerkleProof(manifestHashes[leafIndex], leafIndex, treeSize, proof, rootHex),
        true,
        `Expected valid RFC 9162 proof for treeSize=${treeSize}, leafIndex=${leafIndex}`,
      );

      // Wrong leafIndex must fail whenever treeSize > 1
      if (treeSize > 1) {
        const wrongIdx = (leafIndex + 1) % treeSize;
        assert.equal(
          verifier.verifyMerkleProof(manifestHashes[leafIndex], wrongIdx, treeSize, proof, rootHex),
          false,
          `Expected wrong leafIndex=${wrongIdx} to fail for treeSize=${treeSize}`,
        );
      }

      // Tree height change (treeSize * 2) must ALWAYS fail for every leafIndex
      assert.equal(
        verifier.verifyMerkleProof(manifestHashes[leafIndex], leafIndex, treeSize * 2, proof, rootHex),
        false,
        `Expected wrong treeSize=${treeSize * 2} to fail for treeSize=${treeSize}, leafIndex=${leafIndex}`,
      );

      // Whenever treeSize is a power of 2 (height grows) OR leafIndex is the rightmost leaf
      // (split geometry changes), treeSize + 1 must fail at the inclusion-proof math level
      const isPowerOfTwo = (treeSize & (treeSize - 1)) === 0;
      if (isPowerOfTwo || leafIndex === treeSize - 1) {
        assert.equal(
          verifier.verifyMerkleProof(manifestHashes[leafIndex], leafIndex, treeSize + 1, proof, rootHex),
          false,
          `Expected wrong treeSize=${treeSize + 1} to fail for treeSize=${treeSize}, leafIndex=${leafIndex}`,
        );
      }
    }
  }

  // Even for leafIndex=0 in treeSize=3 (where a 4-leaf tree shares the same 2-step right-sibling shape),
  // mutating passport.treeSize to 4 against a checkpoint signed for treeSize=3 must return INVALID
  const sizeSpoofLeaf0 = buildHardenedPassport({
    treeSize: 3,
    leafIndex: 0,
    mutateClaims: (c) => {
      c.treeSize = 4;
    },
  });
  const rSpoof = verifyPassportOffline(sizeSpoofLeaf0.passport, sizeSpoofLeaf0.keys);
  assert.equal(rSpoof.verdict, "INVALID");
  assert.equal(rSpoof.checks.anchorConsistent, false);

  // Out-of-bounds leafIndex >= treeSize -> INVALID
  const oob = buildHardenedPassport({
    mutateClaims: (c) => {
      c.leafIndex = c.treeSize;
    },
  });
  assert.equal(verifyPassportOffline(oob.passport, oob.keys).verdict, "INVALID");

  // Extra trailing proof element on treeSize=1 -> INVALID
  const extraProof = buildHardenedPassport({
    treeSize: 1,
    leafIndex: 0,
    mutateClaims: (c) => {
      c.merkleProof = ["0".repeat(64)];
    },
  });
  assert.equal(verifyPassportOffline(extraProof.passport, extraProof.keys).checks.merkleProof, false);

  // Old object format with `position` must be rejected by strict structure validation
  const oldFmt = buildHardenedPassport({
    mutateClaims: (c) => {
      c.merkleProof = [{ position: "right", data: c.merkleProof[0] }];
    },
  });
  assert.equal(verifyPassportOffline(oldFmt.passport, oldFmt.keys).checks.structureValid, false);
});

test("6. Anchor checkpoint: requires pinned log key, matching rootHash AND treeSize; fabricated logId is INVALID; non-anchored sets anchorVerified=false", () => {
  // Anchored without pinned log key -> INVALID
  const anchored = buildHardenedPassport({ anchorStatus: "anchored" });
  const rNoLogKey = verifyPassportOffline(anchored.passport, {
    signerPublicKeyPem: anchored.keys.signerPublicKeyPem,
    notaryPublicKeyPem: anchored.keys.notaryPublicKeyPem,
  });
  assert.equal(rNoLogKey.verdict, "INVALID");
  assert.equal(rNoLogKey.anchorVerified, false);

  // Fabricated logId without checkpoint -> INVALID
  const fakeAnchor = buildHardenedPassport({
    mutateClaims: (c) => {
      c.anchor = { status: "anchored", logId: "fabricated-log-123", checkpoint: null };
    },
  });
  assert.equal(verifyPassportOffline(fakeAnchor.passport, fakeAnchor.keys).verdict, "INVALID");

  // Checkpoint rootHash mismatch -> INVALID
  const rootMismatch = buildHardenedPassport({
    mutateClaims: (c, { log }) => {
      const cp = { ...c.anchor.checkpoint };
      delete cp.signature;
      cp.rootHash = "f".repeat(64);
      const sig = sign(
        null,
        Buffer.from(`daa:v1:checkpoint:${verifier.hashCanonicalJson(cp)}`, "utf8"),
        log.privateKey,
      ).toString("hex");
      c.anchor.checkpoint = { ...cp, signature: sig };
    },
  });
  assert.equal(verifyPassportOffline(rootMismatch.passport, rootMismatch.keys).verdict, "INVALID");

  // Checkpoint treeSize mismatch against passport.treeSize -> INVALID
  const sizeMismatch = buildHardenedPassport({
    treeSize: 3,
    leafIndex: 1,
    mutateClaims: (c, { log }) => {
      const cp = { ...c.anchor.checkpoint };
      delete cp.signature;
      cp.treeSize = 99;
      const sig = sign(
        null,
        Buffer.from(`daa:v1:checkpoint:${verifier.hashCanonicalJson(cp)}`, "utf8"),
        log.privateKey,
      ).toString("hex");
      c.anchor.checkpoint = { ...cp, signature: sig };
    },
  });
  const rSizeMismatch = verifyPassportOffline(sizeMismatch.passport, sizeMismatch.keys);
  assert.equal(rSizeMismatch.verdict, "INVALID");
  assert.equal(rSizeMismatch.checks.anchorConsistent, false);

  // Anchor downgrade attack: compromised notary strips anchor to "simulated" (checkpoint: null)
  // and re-signs passportSignature -> default policy (requireAnchor=true) MUST return INVALID
  const sim = buildHardenedPassport({ anchorStatus: "simulated" });
  const rSimDefault = verifyPassportOffline(sim.passport, {
    signerPublicKeyPem: sim.keys.signerPublicKeyPem,
    notaryPublicKeyPem: sim.keys.notaryPublicKeyPem,
  });
  assert.equal(rSimDefault.verdict, "INVALID");
  assert.equal(rSimDefault.valid, false);
  assert.equal(rSimDefault.anchorVerified, false);
  assert.equal(rSimDefault.checks.anchorRequiredSatisfied, false);

  // Explicit requireAnchor: true also rejects simulated passport
  const rSimExplicitReq = verifyPassportOffline(
    sim.passport,
    {
      signerPublicKeyPem: sim.keys.signerPublicKeyPem,
      notaryPublicKeyPem: sim.keys.notaryPublicKeyPem,
    },
    { requireAnchor: true },
  );
  assert.equal(rSimExplicitReq.verdict, "INVALID");
  assert.equal(rSimExplicitReq.anchorVerified, false);

  // Explicit opt-out (requireAnchor: false / CLI --allow-unanchored) allows valid simulated passport
  // while still reporting anchorVerified: false
  const rSimAllowed = verifyPassportOffline(
    sim.passport,
    {
      signerPublicKeyPem: sim.keys.signerPublicKeyPem,
      notaryPublicKeyPem: sim.keys.notaryPublicKeyPem,
    },
    { requireAnchor: false },
  );
  assert.equal(rSimAllowed.verdict, "VALID");
  assert.equal(rSimAllowed.anchorVerified, false);
  assert.equal(rSimAllowed.checks.anchorRequiredSatisfied, true);
});

test("7. Privacy: salted contentSha256 (32-byte private salt) produces distinct hashes for identical content", () => {
  const c1 = verifier.hashContentSalted("yes");
  const c2 = verifier.hashContentSalted("yes");
  assert.equal(c1.saltHex.length, 64);
  assert.equal(c1.contentSha256.length, 64);
  assert.notEqual(c1.saltHex, c2.saltHex);
  assert.notEqual(c1.contentSha256, c2.contentSha256);

  const fixedSalt = Buffer.alloc(32, 0xab);
  const det = verifier.hashContentSalted("hello", fixedSalt);
  const expected = createHash("sha256")
    .update(Buffer.concat([fixedSalt, Buffer.from("hello", "utf8")]))
    .digest("hex");
  assert.equal(det.contentSha256, expected);
});

test("8. Canonical JSON (-0 literal in test-vectors.json), runtime manifest hash vector, and RFC 9162 Merkle vector", () => {
  const testVectors = JSON.parse(readFileSync("spec/test-vectors.json", "utf8"));
  const cv = testVectors.canonicalJsonVector;

  assert.equal(Object.is(cv.inputA.z, -0), true);
  assert.equal(verifier.canonicalJson(cv.inputA), cv.expectedCanonicalJson);
  assert.equal(verifier.hashCanonicalJson(cv.inputA), cv.expectedSha256);

  const mhv = testVectors.runtimeManifestHashVector;
  assert.equal(
    verifier.computeManifestHash({ action: mhv.action, manifest: mhv.manifest }),
    mhv.expectedManifestHashSha256,
  );

  const mv = testVectors.rfc9162MerkleVector;
  assert.equal(
    verifier.verifyMerkleProof(
      mv.targetManifestHash,
      mv.targetLeafIndex,
      mv.treeSize,
      mv.proofForTarget,
      mv.expectedMerkleRoot,
    ),
    true,
  );
  assert.equal(typeof mv.proofForTarget[0], "string");
});

test("9. Checked-in reference examples (valid-passport.json and tampered-passport.json) verify as expected", () => {
  const validDoc = JSON.parse(readFileSync("examples/valid-passport.json", "utf8"));
  const tamperedDoc = JSON.parse(readFileSync("examples/tampered-passport.json", "utf8"));
  const keys = {
    signerPublicKeyPem: readFileSync("examples/test-signer-public.pem", "utf8"),
    notaryPublicKeyPem: readFileSync("examples/test-notary-public.pem", "utf8"),
    logPublicKeyPem: readFileSync("examples/test-log-public.pem", "utf8"),
  };

  const rValid = verifyPassportOffline(validDoc, keys);
  assert.equal(rValid.verdict, "VALID");
  assert.equal(rValid.anchorVerified, true);
  assert.equal(rValid.checks.manifestHashMatch, true);

  const rTampered = verifyPassportOffline(tamperedDoc, keys);
  assert.equal(rTampered.verdict, "INVALID");
  assert.equal(rTampered.checks.manifestHashMatch, false);
});

test("10. CLI anchor policy: default & --require-anchor reject unanchored passports (exit 1); --allow-unanchored allows valid simulated passports (exit 0)", () => {
  const sim = buildHardenedPassport({ anchorStatus: "simulated" });
  const tmpDir = mkdtempSync(join(os.tmpdir(), "daa-cli-test-"));
  try {
    const passportPath = join(tmpDir, "simulated-passport.json");
    const signerPath = join(tmpDir, "signer.pem");
    const notaryPath = join(tmpDir, "notary.pem");
    writeFileSync(passportPath, JSON.stringify(sim.passport, null, 2), "utf8");
    writeFileSync(signerPath, sim.keys.signerPublicKeyPem, "utf8");
    writeFileSync(notaryPath, sim.keys.notaryPublicKeyPem, "utf8");

    // Default CLI behavior (requireAnchor=true) must reject simulated passport with exit 1
    const rDefault = spawnSync(
      process.execPath,
      ["verifier/verify-passport.mjs", passportPath, "--signer", signerPath, "--notary", notaryPath],
      { encoding: "utf8" },
    );
    assert.equal(rDefault.status, 1);
    const outDefault = JSON.parse(rDefault.stdout);
    assert.equal(outDefault.verdict, "INVALID");
    assert.equal(outDefault.anchorVerified, false);

    // Explicit --require-anchor must reject simulated passport with exit 1
    const rReq = spawnSync(
      process.execPath,
      [
        "verifier/verify-passport.mjs",
        passportPath,
        "--signer",
        signerPath,
        "--notary",
        notaryPath,
        "--require-anchor",
      ],
      { encoding: "utf8" },
    );
    assert.equal(rReq.status, 1);
    assert.equal(JSON.parse(rReq.stdout).verdict, "INVALID");

    // Explicit --allow-unanchored allows valid simulated passport with exit 0 and anchorVerified=false
    const rAllow = spawnSync(
      process.execPath,
      [
        "verifier/verify-passport.mjs",
        passportPath,
        "--signer",
        signerPath,
        "--notary",
        notaryPath,
        "--allow-unanchored",
      ],
      { encoding: "utf8" },
    );
    assert.equal(rAllow.status, 0);
    const outAllow = JSON.parse(rAllow.stdout);
    assert.equal(outAllow.verdict, "VALID");
    assert.equal(outAllow.anchorVerified, false);

    // Conflicting flags must fail with exit 2
    const rConflict = spawnSync(
      process.execPath,
      [
        "verifier/verify-passport.mjs",
        passportPath,
        "--signer",
        signerPath,
        "--notary",
        notaryPath,
        "--require-anchor",
        "--allow-unanchored",
      ],
      { encoding: "utf8" },
    );
    assert.equal(rConflict.status, 2);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
