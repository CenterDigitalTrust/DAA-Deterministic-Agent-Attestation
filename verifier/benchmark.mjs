#!/usr/bin/env node
/**
 * DAA Offline Verification & Signing Throughput Benchmark
 * Zero external dependencies (node:crypto, node:fs, node:perf_hooks).
 *
 * Usage:
 *   node verifier/benchmark.mjs [iterations]
 */

import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { hashCanonicalJson, verifyPassportOffline } from "./verify-passport.mjs";

const iterations = Math.max(100, Number(process.argv[2] ?? 1000));
const passport = JSON.parse(readFileSync("examples/valid-passport.json", "utf8"));
const pubPem = readFileSync("examples/test-public-key.pem", "utf8");

// Warm-up
for (let i = 0; i < 50; i++) {
  const r = verifyPassportOffline(passport, pubPem);
  if (!r.valid) throw new Error("Benchmark reference passport failed verification");
}

// 1. Offline Verification Benchmark (schema + key pin + 2x Ed25519 + Merkle + anchor)
const verifyLatencies = [];
const t0 = performance.now();
for (let i = 0; i < iterations; i++) {
  const s = performance.now();
  const r = verifyPassportOffline(passport, pubPem);
  if (!r.valid) throw new Error("Unexpected invalid result during benchmark");
  verifyLatencies.push(performance.now() - s);
}
const verifyTotalMs = performance.now() - t0;
verifyLatencies.sort((a, b) => a - b);

// 2. Attestation Signing Benchmark (canonical JSON + SHA-256 + 2x Ed25519)
const { privateKey } = generateKeyPairSync("ed25519");
const { passportSignature: _unused, ...claims } = passport;
const t1 = performance.now();
for (let i = 0; i < iterations; i++) {
  sign(null, Buffer.from(claims.manifest.manifestHashSha256, "utf8"), privateKey);
  sign(null, Buffer.from(hashCanonicalJson(claims), "utf8"), privateKey);
}
const signTotalMs = performance.now() - t1;

const summary = {
  runtime: `Node.js ${process.version}`,
  iterations,
  externalDependencies: 0,
  llmCalls: 0,
  verification: {
    totalMs: Number(verifyTotalMs.toFixed(2)),
    avgMs: Number((verifyTotalMs / iterations).toFixed(3)),
    p95Ms: Number((verifyLatencies[Math.floor(iterations * 0.95)] ?? 0).toFixed(3)),
    passportsPerSec: Math.round((iterations / verifyTotalMs) * 1000),
  },
  signing: {
    totalMs: Number(signTotalMs.toFixed(2)),
    avgMs: Number((signTotalMs / iterations).toFixed(3)),
    passportsPerSec: Math.round((iterations / signTotalMs) * 1000),
  },
};

console.log(JSON.stringify(summary, null, 2));
