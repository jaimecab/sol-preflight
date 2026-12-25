import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditIdl, diffIdls } from '../src/idl-auditor.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export function runBenchmark(iterations = 500) {
  const v1 = JSON.parse(fs.readFileSync(path.join(__dirname, '../fixtures/vault-v1.json'), 'utf8'));
  const v2 = JSON.parse(fs.readFileSync(path.join(__dirname, '../fixtures/vault-v2.json'), 'utf8'));

  // Warmup
  for (let i = 0; i < 20; i++) {
    auditIdl(v1);
    diffIdls(v1, v2);
  }

  const t0 = performance.now();
  let lastAudit = null;
  for (let i = 0; i < iterations; i++) {
    lastAudit = auditIdl(v1);
  }
  const auditMs = performance.now() - t0;

  const t1 = performance.now();
  let lastDiff = null;
  for (let i = 0; i < iterations; i++) {
    lastDiff = diffIdls(v1, v2);
  }
  const diffMs = performance.now() - t1;

  return {
    nodeVersion: process.version,
    iterations,
    audit: {
      totalMs: Number(auditMs.toFixed(2)),
      avgMsPerIdl: Number((auditMs / iterations).toFixed(4)),
      idlsPerSec: Math.round(iterations / (auditMs / 1000)),
      findingsDetected: lastAudit.findings.length,
    },
    diff: {
      totalMs: Number(diffMs.toFixed(2)),
      avgMsPerPair: Number((diffMs / iterations).toFixed(4)),
      pairsPerSec: Math.round(iterations / (diffMs / 1000)),
      breakingDetected: lastDiff.counts.breaking,
    },
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  console.log(JSON.stringify(runBenchmark(500), null, 2));
}
