#!/usr/bin/env node
/**
 * DAA Hardened Offline Verification & Signing Benchmark
 * Zero external dependencies (node:crypto, node:fs, node:os, node:perf_hooks).
 *
 * Usage:
 *   node verifier/benchmark.mjs [iterations]
 */

import { readFileSync } from "node:fs";
import os from "node:os";
import { performance } from "node:perf_hooks";
import {
  buildRfc9162MerkleBatch,
  createSaltedManifest,
  createSignedPassport,
  generateEphemeralKeyPair,
  signCheckpoint,
} from "./generate-passport.mjs";
import { verifyPassportOffline } from "./verify-passport.mjs";

const iterations = Math.max(100, Number(process.argv[2] ?? 1000));
const passport = JSON.parse(readFileSync("examples/valid-passport.json", "utf8"));
const pinnedKeys = {
  signerPublicKeyPem: readFileSync("examples/test-signer-public.pem", "utf8"),
  notaryPublicKeyPem: readFileSync("examples/test-notary-public.pem", "utf8"),
  logPublicKeyPem: readFileSync("examples/test-log-public.pem", "utf8"),
};

// Warm-up
for (let i = 0; i < 50; i++) {
  const r = verifyPassportOffline(passport, pinnedKeys);
  if (!r.valid || !r.anchorVerified) {
    throw new Error("Reference passport failed warm-up verification");
  }
}

// 1. Full 3-Key Offline Verification (strict nested schema + manifestHash recomputation + 3x Ed25519 + RFC 9162 Merkle + checkpoint)
const verifyLatencies = [];
const t0 = performance.now();
for (let i = 0; i < iterations; i++) {
  const s = performance.now();
  const r = verifyPassportOffline(passport, pinnedKeys);
  if (!r.valid || !r.anchorVerified) throw new Error("Unexpected invalid result");
  verifyLatencies.push(performance.now() - s);
}
const verifyTotalMs = performance.now() - t0;
verifyLatencies.sort((a, b) => a - b);

// 2. Full 3-Key Attestation Issuance (32-byte salted SHA-256 + runtime manifest hash + 3x Ed25519 + RFC 9162 single-leaf root)
const signerKey = generateEphemeralKeyPair("bench-signer");
const notaryKey = generateEphemeralKeyPair("bench-notary");
const logKey = generateEphemeralKeyPair("bench-log");

const t1 = performance.now();
for (let i = 0; i < iterations; i++) {
  const { manifest } = createSaltedManifest({
    content: "benchmark-agent-payload",
    action: passport.action,
    signerKey,
  });
  const batch = buildRfc9162MerkleBatch([manifest.manifestHashSha256]);
  const cp = signCheckpoint({
    logId: "bench-log",
    treeSize: batch.treeSize,
    rootHash: batch.merkleRoot,
    timestamp: "2026-12-25T07:00:05.000Z",
    logKey,
  });
  createSignedPassport({
    notaryKey,
    action: passport.action,
    manifest,
    leafIndex: 0,
    treeSize: batch.treeSize,
    merkleRoot: batch.merkleRoot,
    merkleProof: batch.getProof(0),
    anchor: { status: "anchored", checkpoint: cp },
  });
}
const signTotalMs = performance.now() - t1;

const cpus = os.cpus();
const cpuModel = (cpus[0]?.model ?? "unknown").trim();

const summary = {
  environment: {
    cpuModel,
    logicalCores: cpus.length,
    platform: `${os.platform()} ${os.arch()}`,
    runtime: `Node.js ${process.version}`,
  },
  iterations,
  externalDependencies: 0,
  llmCalls: 0,
  verification3Key: {
    totalMs: Number(verifyTotalMs.toFixed(2)),
    avgMs: Number((verifyTotalMs / iterations).toFixed(3)),
    p95Ms: Number((verifyLatencies[Math.floor(iterations * 0.95)] ?? 0).toFixed(3)),
    passportsPerSec: Math.round((iterations / verifyTotalMs) * 1000),
  },
  issuance3Key: {
    totalMs: Number(signTotalMs.toFixed(2)),
    avgMs: Number((signTotalMs / iterations).toFixed(3)),
    passportsPerSec: Math.round((iterations / signTotalMs) * 1000),
  },
};

console.log(JSON.stringify(summary, null, 2));
