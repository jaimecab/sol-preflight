#!/usr/bin/env node
import fs from 'node:fs';
import { auditIdl, diffIdls } from '../src/idl-auditor.mjs';
import { estimatePreflightFees, DEFAULT_RPC_URL } from '../src/rpc-preflight.mjs';
import { startMcpStdioServer } from '../src/mcp-server.mjs';
import { runBenchmark } from '../scripts/benchmark.mjs';

function parseFlags(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok.startsWith('--')) {
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    } else {
      positional.push(tok);
    }
  }
  return { positional, flags };
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

async function main() {
  const { positional, flags } = parseFlags(process.argv.slice(2));
  const cmd = positional[0];

  if (!cmd || cmd === 'help' || flags.help) {
    console.log([
      'sol-preflight — Solana Anchor IDL Auditor, Upgrade Differ, RPC Estimator & MCP Server',
      '',
      'Usage:',
      '  sol-preflight audit <idl.json> [--json]',
      '  sol-preflight diff <old-idl.json> <new-idl.json> [--json]',
      '  sol-preflight fees [--rpc <url>] [--bytes <n>] [--json]',
      '  sol-preflight mcp',
      '  sol-preflight benchmark [--iterations <n>]',
    ].join('\n'));
    process.exit(0);
  }

  if (cmd === 'audit') {
    const file = positional[1];
    if (!file) throw new Error('Missing IDL file path. Usage: sol-preflight audit <idl.json>');
    const report = auditIdl(readJson(file));
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`Program: ${report.program} v${report.version} (spec ${report.spec})`);
      console.log(`Verdict: ${report.verdict} | Risk Score: ${report.riskScore}/100 | Instructions: ${report.instructionCount}`);
      console.log(`Counts:  critical=${report.counts.critical} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low}`);
      for (const f of report.findings) {
        console.log(`  [${f.severity.toUpperCase()}] ${f.rule}: ${f.message}`);
      }
    }
    if (report.verdict === 'FAIL') process.exitCode = 1;
    return;
  }

  if (cmd === 'diff') {
    const [oldFile, newFile] = positional.slice(1);
    if (!oldFile || !newFile) throw new Error('Usage: sol-preflight diff <old-idl.json> <new-idl.json>');
    const report = diffIdls(readJson(oldFile), readJson(newFile));
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`Program: ${report.program} (${report.fromVersion} -> ${report.toVersion})`);
      console.log(`Compatible: ${report.compatible} | Recommended Bump: ${report.recommendedSemverBump}`);
      console.log(`Counts:     breaking=${report.counts.breaking} warning=${report.counts.warning} safe=${report.counts.safe}`);
      for (const c of report.changes) {
        console.log(`  [${c.severity.toUpperCase()}] ${c.kind}: ${c.message}`);
      }
    }
    if (!report.compatible) process.exitCode = 1;
    return;
  }

  if (cmd === 'fees') {
    const rpcUrl = typeof flags.rpc === 'string' ? flags.rpc : DEFAULT_RPC_URL;
    const sampleByteLength = flags.bytes ? Number(flags.bytes) : 165;
    const report = await estimatePreflightFees({ rpcUrl, sampleByteLength });
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`RPC:     ${report.rpcUrl} (health=${report.health}, latency=${report.latencyMs}ms)`);
      console.log(`Slot:    ${report.slot} | Samples: ${report.sampleCount}`);
      console.log(`Fees:    p50=${report.priorityFeeMicroLamportsPerCU.p50} p75=${report.priorityFeeMicroLamportsPerCU.p75} p90=${report.priorityFeeMicroLamportsPerCU.p90} microLamports/CU`);
      console.log(`Rent:    ${report.rentExemption.lamports} lamports (${report.rentExemption.sol} SOL) for ${report.rentExemption.bytes} bytes`);
    }
    return;
  }

  if (cmd === 'mcp') {
    startMcpStdioServer();
    return;
  }

  if (cmd === 'benchmark') {
    const iterations = flags.iterations ? Number(flags.iterations) : 500;
    const result = runBenchmark(iterations);
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
