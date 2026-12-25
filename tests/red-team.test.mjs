import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { readFileSync } from "node:fs";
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

function expectedLeafHash(manifestHashHex) {
  return createHash("sha256")
    .update(Buffer.concat([Buffer.from([0x00]), Buffer.from(manifestHashHex, "hex")]))
    .digest();
}

function expectedNodeHash(aBuf, bBuf) {
  const pair =
    Buffer.compare(aBuf, bBuf) <= 0 ? Buffer.concat([aBuf, bBuf]) : Buffer.concat([bBuf, aBuf]);
  return createHash("sha256")
    .update(Buffer.concat([Buffer.from([0x01]), pair]))
    .digest();
}

function buildHardenedPassport(opts = {}) {
  const signer = opts.signer ?? genKey();
  const notary = opts.notary ?? genKey();
  const log = opts.log ?? genKey();
  const status = opts.anchorStatus ?? "anchored";

  const salt = randomBytes(32);
  const contentSha256 = createHash("sha256")
    .update(Buffer.concat([salt, Buffer.from("confidential-agent-output", "utf8")]))
    .digest("hex");
  const manifestHashSha256 = createHash("sha256")
    .update(`manifest:${contentSha256}`, "utf8")
    .digest("hex");

  const leaf0 = expectedLeafHash(manifestHashSha256);
  const siblingHashHex = expectedLeafHash(
    createHash("sha256").update("sibling-manifest", "utf8").digest("hex"),
  ).toString("hex");
  const merkleRoot = expectedNodeHash(leaf0, Buffer.from(siblingHashHex, "hex")).toString("hex");

  let checkpoint = null;
  if (status === "anchored") {
    const cpBody = {
      logId: "test-transparency-log-v1",
      treeSize: 2,
      rootHash: merkleRoot,
      timestamp: "2026-12-25T07:00:05.000Z",
      logKeyId: "daa-log-ed25519-v1",
      logPublicKeyHex: log.pubHex,
    };
    const cpDigest = verifier.hashCanonicalJson(cpBody);
    const cpSig = sign(null, Buffer.from(`daa:v1:checkpoint:${cpDigest}`, "utf8"), log.privateKey).toString(
      "hex",
    );
    checkpoint = { ...cpBody, signature: cpSig };
  }

  const claims = {
    schema: "machine-transaction-passport/v1",
    issuer: "https://centerfordigitaltrust.org/daa/v1",
    notary: { keyId: "daa-notary-ed25519-v1", publicKeyHex: notary.pubHex },
    action: {
      id: "3fa85f64-5717-4562-b3fc-2c963f66afa6",
      status: "ATTESTED",
      capabilityId: "deterministic_json_validation",
      executionMode: "single_invocation",
      createdAt: "2026-12-25T07:00:00.000Z",
    },
    manifest: {
      id: "7c9e6679-7425-40de-944b-e07fc1f90ae7",
      contentSha256,
      manifestHashSha256,
      signer: { keyId: "daa-signer-ed25519-v1", publicKeyHex: signer.pubHex },
      ed25519Signature: sign(
        null,
        Buffer.from(`daa:v1:manifest:${manifestHashSha256}`, "utf8"),
        signer.privateKey,
      ).toString("hex"),
    },
    merkleRoot,
    merkleProof: [siblingHashHex],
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

test("1. Strict nested schema: action.prompt and manifest.email are rejected as INVALID", () => {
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

test("2. Strict schema constraints: invalid issuer URI, oversized strings, and non-ISO dates return INVALID", () => {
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
      c.action.createdAt = "2026-12-25"; // date-only, not RFC3339 date-time
    },
  });
  assert.equal(verifyPassportOffline(badDate, k3).checks.structureValid, false);

  const { passport: impossibleDate, keys: k4 } = buildHardenedPassport({
    mutateClaims: (c) => {
      c.action.createdAt = "2026-02-30T00:00:00Z"; // impossible calendar date
    },
  });
  assert.equal(verifyPassportOffline(impossibleDate, k4).checks.structureValid, false);
});

test("3. Domain separation & distinct keys: same key for signer and notary is INVALID; manifest sig cannot substitute passport sig", () => {
  // Valid 3-key passport passes
  const valid = buildHardenedPassport();
  const ok = verifyPassportOffline(valid.passport, valid.keys);
  assert.equal(ok.verdict, "VALID");
  assert.equal(ok.valid, true);
  assert.equal(ok.anchorVerified, true);

  // Same key for signer and notary -> INVALID
  const shared = genKey();
  const sameKey = buildHardenedPassport({ signer: shared, notary: shared });
  const rSame = verifyPassportOffline(sameKey.passport, sameKey.keys);
  assert.equal(rSame.verdict, "INVALID");
  assert.equal(rSame.checks.distinctKeys, false);

  // Same key for notary and log -> INVALID
  const sharedLog = genKey();
  const sameNotaryLog = buildHardenedPassport({ notary: sharedLog, log: sharedLog });
  assert.equal(verifyPassportOffline(sameNotaryLog.passport, sameNotaryLog.keys).checks.distinctKeys, false);

  // Domain separation: manifest signature cannot be reused as passportSignature
  const reused = buildHardenedPassport();
  const manifestSigReused = {
    ...reused.passport,
    passportSignature: reused.passport.manifest.ed25519Signature,
  };
  const rReuse = verifyPassportOffline(manifestSigReused, reused.keys);
  assert.equal(rReuse.verdict, "INVALID");
  assert.equal(rReuse.checks.passportSignature, false);

  // Domain separation (same key, same digest, wrong prefix):
  // Notary signing "daa:v1:manifest:" + claimsDigest cannot verify as passportSignature
  const crossDomain = buildHardenedPassport();
  const { passportSignature: _drop1, ...cdClaims } = crossDomain.passport;
  const wrongPrefixPassportSig = sign(
    null,
    Buffer.from(`daa:v1:manifest:${verifier.hashCanonicalJson(cdClaims)}`, "utf8"),
    crossDomain.rawKeys.notary.privateKey,
  ).toString("hex");
  const rWrongPrefixPassport = verifyPassportOffline(
    { ...cdClaims, passportSignature: wrongPrefixPassportSig },
    crossDomain.keys,
  );
  assert.equal(rWrongPrefixPassport.verdict, "INVALID");
  assert.equal(rWrongPrefixPassport.checks.passportSignature, false);

  // Signer signing "daa:v1:passport:" + manifestHashSha256 cannot verify as manifest.ed25519Signature
  const wrongPrefixManifest = buildHardenedPassport({
    mutateClaims: (c, { signer }) => {
      c.manifest.ed25519Signature = sign(
        null,
        Buffer.from(`daa:v1:passport:${c.manifest.manifestHashSha256}`, "utf8"),
        signer.privateKey,
      ).toString("hex");
    },
  });
  const rWrongPrefixManifest = verifyPassportOffline(
    wrongPrefixManifest.passport,
    wrongPrefixManifest.keys,
  );
  assert.equal(rWrongPrefixManifest.verdict, "INVALID");
  assert.equal(rWrongPrefixManifest.checks.manifestSignature, false);

  // Even if notary signs raw claimsDigest WITHOUT "daa:v1:passport:" prefix, verifier must reject
  const rawSigned = buildHardenedPassport();
  const { passportSignature: _drop2, ...claimsOnly } = rawSigned.passport;
  const unprefixedSig = sign(
    null,
    Buffer.from(verifier.hashCanonicalJson(claimsOnly), "utf8"),
    rawSigned.rawKeys.notary.privateKey,
  ).toString("hex");
  const rNoPrefix = verifyPassportOffline(
    { ...claimsOnly, passportSignature: unprefixedSig },
    rawSigned.keys,
  );
  assert.equal(rNoPrefix.verdict, "INVALID");
  assert.equal(rNoPrefix.checks.passportSignature, false);
});

test("4. Merkle domain separation (0x00 leaf / 0x01 node) and removal of position field", () => {
  assert.equal(typeof verifier.hashMerkleLeaf, "function");
  assert.equal(typeof verifier.hashMerkleNode, "function");
  assert.equal(typeof verifier.verifyMerkleProof, "function");

  // Old object format with `position` must be rejected by strict structure validation
  const oldFmt = buildHardenedPassport({
    mutateClaims: (c) => {
      c.merkleProof = [{ position: "right", data: c.merkleProof[0] }];
    },
  });
  assert.equal(verifyPassportOffline(oldFmt.passport, oldFmt.keys).checks.structureValid, false);

  // Second-preimage defense: leaf hash with 0x00 prefix differs from raw manifest hash
  const manifestHex = createHash("sha256").update("m").digest("hex");
  assert.notEqual(verifier.hashMerkleLeaf(manifestHex).toString("hex"), manifestHex);

  // Forged proof sibling fails merkleProof
  const forged = buildHardenedPassport({
    mutateClaims: (c) => {
      const s = c.merkleProof[0];
      c.merkleProof[0] = (s[0] === "0" ? "1" : "0") + s.slice(1);
    },
  });
  const rForged = verifyPassportOffline(forged.passport, forged.keys);
  assert.equal(rForged.verdict, "INVALID");
  assert.equal(rForged.checks.merkleProof, false);
});

test("5. Anchor checkpoint: anchored requires signed checkpoint + pinned log key; fabricated logId without checkpoint is INVALID; non-anchored sets anchorVerified=false", () => {
  // Anchored without pinned log key -> INVALID
  const anchored = buildHardenedPassport({ anchorStatus: "anchored" });
  const rNoLogKey = verifyPassportOffline(anchored.passport, {
    signerPublicKeyPem: anchored.keys.signerPublicKeyPem,
    notaryPublicKeyPem: anchored.keys.notaryPublicKeyPem,
  });
  assert.equal(rNoLogKey.verdict, "INVALID");
  assert.equal(rNoLogKey.anchorVerified, false);

  // Fabricated logId without signed checkpoint -> INVALID
  const fakeAnchor = buildHardenedPassport({
    mutateClaims: (c) => {
      c.anchor = { status: "anchored", logId: "fabricated-log-123", checkpoint: null };
    },
  });
  const rFake = verifyPassportOffline(fakeAnchor.passport, fakeAnchor.keys);
  assert.equal(rFake.verdict, "INVALID");
  assert.equal(rFake.anchorVerified, false);

  // Checkpoint rootHash mismatch with merkleRoot -> INVALID
  const mismatch = buildHardenedPassport({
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
  const rMismatch = verifyPassportOffline(mismatch.passport, mismatch.keys);
  assert.equal(rMismatch.verdict, "INVALID");
  assert.equal(rMismatch.anchorVerified, false);

  // Simulated status (checkpoint: null) -> VALID with anchorVerified: false
  const sim = buildHardenedPassport({ anchorStatus: "simulated" });
  const rSim = verifyPassportOffline(sim.passport, {
    signerPublicKeyPem: sim.keys.signerPublicKeyPem,
    notaryPublicKeyPem: sim.keys.notaryPublicKeyPem,
  });
  assert.equal(rSim.verdict, "VALID");
  assert.equal(rSim.anchorVerified, false);
});

test("6. Privacy: salted contentSha256 (32-byte private salt) produces distinct hashes for identical content", () => {
  assert.equal(typeof verifier.hashContentSalted, "function");
  const c1 = verifier.hashContentSalted("yes");
  const c2 = verifier.hashContentSalted("yes");
  assert.equal(c1.saltHex.length, 64); // 32 bytes
  assert.equal(c1.contentSha256.length, 64);
  assert.notEqual(c1.saltHex, c2.saltHex);
  assert.notEqual(c1.contentSha256, c2.contentSha256);

  // Deterministic given explicit 32-byte salt
  const fixedSalt = Buffer.alloc(32, 0xab);
  const det = verifier.hashContentSalted("hello", fixedSalt);
  const expected = createHash("sha256")
    .update(Buffer.concat([fixedSalt, Buffer.from("hello", "utf8")]))
    .digest("hex");
  assert.equal(det.contentSha256, expected);
});

test("7. Canonical JSON handles real JavaScript -0 and matches expectedCanonicalJson string + spec/test-vectors.json", () => {
  assert.equal(typeof verifier.canonicalJson, "function");
  const testVectors = JSON.parse(readFileSync("spec/test-vectors.json", "utf8"));
  const cv = testVectors.canonicalJsonVector;

  // Verify the JSON test vector itself parses inputA.z as a real IEEE-754 -0
  assert.equal(Object.is(cv.inputA.z, -0), true);
  assert.equal(verifier.canonicalJson(cv.inputA), cv.expectedCanonicalJson);
  assert.equal(verifier.hashCanonicalJson(cv.inputA), cv.expectedSha256);

  // Also test an independently constructed in-memory object with real -0 and shuffled keys
  const withRealNegZero = {
    m: "daa-v1",
    a: { alpha: [3, 1, 2], beta: true },
    z: -0,
  };
  assert.equal(Object.is(withRealNegZero.z, -0), true);
  assert.equal(verifier.canonicalJson(withRealNegZero), cv.expectedCanonicalJson);
  assert.equal(verifier.hashCanonicalJson(withRealNegZero), cv.expectedSha256);

  const mv = testVectors.domainSeparatedMerkleVector;
  assert.equal(
    verifier.verifyMerkleProof(mv.targetManifestHash, mv.proofForTarget, mv.expectedMerkleRoot),
    true,
  );
  // Proof elements must be plain hex strings (no position field)
  assert.equal(typeof mv.proofForTarget[0], "string");
});

test("8. Checked-in reference examples (valid-passport.json and tampered-passport.json) verify as expected", () => {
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

  const rTampered = verifyPassportOffline(tamperedDoc, keys);
  assert.equal(rTampered.verdict, "INVALID");
  assert.equal(rTampered.checks.passportSignature, false);
});
