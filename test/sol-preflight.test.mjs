import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { anchorDiscriminator, auditIdl, diffIdls, normalizeIdl, toSnakeCase } from '../src/idl-auditor.mjs';
import { estimatePreflightFees, percentile } from '../src/rpc-preflight.mjs';
import { handleMcpRequest, MCP_TOOLS } from '../src/mcp-server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.join(__dirname, '..');
const v1 = JSON.parse(fs.readFileSync(path.join(rootDir, 'fixtures/vault-v1.json'), 'utf8'));
const v2 = JSON.parse(fs.readFileSync(path.join(rootDir, 'fixtures/vault-v2.json'), 'utf8'));

test('toSnakeCase and anchorDiscriminator produce deterministic 8-byte hex', () => {
  assert.equal(toSnakeCase('initializeVault'), 'initialize_vault');
  const d1 = anchorDiscriminator('initializeVault');
  const d2 = anchorDiscriminator('initialize_vault');
  assert.equal(d1.length, 16);
  assert.equal(d1, d2);
});

test('normalizeIdl supports Anchor v0.29 legacy fields', () => {
  const legacy = {
    name: 'legacy_prog',
    version: '0.1.0',
    instructions: [
      {
        name: 'deposit',
        accounts: [{ name: 'user', isMut: true, isSigner: true }],
        args: [{ name: 'amount', type: 'u64' }],
      },
    ],
    accounts: [
      {
        name: 'State',
        type: { kind: 'struct', fields: [{ name: 'balance', type: 'u64' }] },
      },
    ],
  };
  const norm = normalizeIdl(legacy);
  assert.equal(norm.spec, '0.29');
  assert.equal(norm.instructions[0].accounts[0].isMut, true);
  assert.equal(norm.instructions[0].accounts[0].isSigner, true);
  assert.equal(norm.accounts[0].fields[0].name, 'balance');
});

test('auditIdl flags missing signer, discriminator collision, unconstrained vault, and duplicate error', () => {
  const report = auditIdl(v1);
  assert.equal(report.verdict, 'FAIL');
  assert.ok(report.counts.critical >= 2);
  const rules = new Set(report.findings.map((f) => f.rule));
  assert.ok(rules.has('DISCRIMINATOR_COLLISION'));
  assert.ok(rules.has('MISSING_SIGNER_ON_MUT_IX'));
  assert.ok(rules.has('SENSITIVE_AUTHORITY_NOT_SIGNER'));
  assert.ok(rules.has('UNCONSTRAINED_MUTABLE_STATE'));
  assert.ok(rules.has('VALUE_MOVEMENT_WITHOUT_SIGNER'));
  assert.ok(rules.has('DUPLICATE_ERROR_CODE'));
});

test('auditIdl passes clean IDL with proper signer and PDA metadata', () => {
  const clean = {
    metadata: { name: 'safe_counter', version: '1.0.0', spec: '0.1.0' },
    instructions: [
      {
        name: 'increment',
        discriminator: [10, 20, 30, 40, 50, 60, 70, 80],
        accounts: [
          { name: 'authority', writable: false, signer: true },
          { name: 'counter', writable: true, pda: { seeds: [] } },
        ],
        args: [],
      },
    ],
    accounts: [],
    errors: [{ code: 6000, name: 'Overflow', msg: 'Counter overflow' }],
  };
  const report = auditIdl(clean);
  assert.equal(report.verdict, 'PASS');
  assert.equal(report.riskScore, 0);
  assert.equal(report.findings.length, 0);
});

test('diffIdls detects breaking instruction, arg, signer, and Borsh state changes', () => {
  const diff = diffIdls(v1, v2);
  assert.equal(diff.compatible, false);
  assert.equal(diff.recommendedSemverBump, 'major');
  const kinds = new Set(diff.changes.map((c) => c.kind));
  assert.ok(kinds.has('INSTRUCTION_REMOVED'));
  assert.ok(kinds.has('INSTRUCTION_ADDED'));
  assert.ok(kinds.has('ARG_TYPE_CHANGED'));
  assert.ok(kinds.has('ARG_ADDED'));
  assert.ok(kinds.has('SIGNER_NOW_REQUIRED'));
  assert.ok(kinds.has('STATE_FIELD_APPENDED'));
});

test('diffIdls returns patch bump for identical IDLs', () => {
  const diff = diffIdls(v1, v1);
  assert.equal(diff.compatible, true);
  assert.equal(diff.recommendedSemverBump, 'patch');
  assert.equal(diff.changes.length, 0);
});

test('diffIdls returns minor bump for additive instruction without state changes', () => {
  const next = structuredClone(v1);
  next.metadata.version = '1.1.0';
  next.instructions.push({
    name: 'ping',
    discriminator: [71, 72, 73, 74, 75, 76, 77, 78],
    accounts: [],
    args: [],
  });
  const diff = diffIdls(v1, next);
  assert.equal(diff.compatible, true);
  assert.equal(diff.recommendedSemverBump, 'minor');
});

test('percentile handles empty and unsorted-to-sorted arrays accurately', () => {
  assert.equal(percentile([], 50), 0);
  assert.equal(percentile([0, 100, 500, 1000, 5000], 50), 500);
  assert.equal(percentile([0, 100, 500, 1000, 5000], 90), 5000);
});

test('estimatePreflightFees computes fee percentiles and rent from mocked RPC', async () => {
  const responses = {
    getHealth: 'ok',
    getSlot: 350123456,
    getRecentPrioritizationFees: [
      { prioritizationFee: 0 },
      { prioritizationFee: 1000 },
      { prioritizationFee: 5000 },
      { prioritizationFee: 12000 },
    ],
    getMinimumBalanceForRentExemption: 2039280,
  };
  const mockFetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    return {
      ok: true,
      json: async () => ({ jsonrpc: '2.0', id: body.id, result: responses[body.method] }),
    };
  };
  const res = await estimatePreflightFees({ rpcUrl: 'https://mock.local', fetchImpl: mockFetch });
  assert.equal(res.health, 'ok');
  assert.equal(res.slot, 350123456);
  assert.equal(res.priorityFeeMicroLamportsPerCU.p50, 1000);
  assert.equal(res.priorityFeeMicroLamportsPerCU.p90, 12000);
  assert.equal(res.rentExemption.lamports, 2039280);
});

test('handleMcpRequest supports initialize, tools/list, sol_audit_idl, and sol_diff_idl', async () => {
  const init = await handleMcpRequest({ jsonrpc: '2.0', id: 1, method: 'initialize' });
  assert.equal(init.result.serverInfo.name, 'sol-preflight');

  const list = await handleMcpRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.equal(list.result.tools.length, MCP_TOOLS.length);

  const auditRes = await handleMcpRequest({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'sol_audit_idl', arguments: { idl: v1 } },
  });
  assert.equal(auditRes.result.isError, false);
  const parsedAudit = JSON.parse(auditRes.result.content[0].text);
  assert.equal(parsedAudit.verdict, 'FAIL');

  const diffRes = await handleMcpRequest({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'sol_diff_idl', arguments: { oldIdl: v1, newIdl: v2 } },
  });
  assert.equal(diffRes.result.isError, false);
  const parsedDiff = JSON.parse(diffRes.result.content[0].text);
  assert.equal(parsedDiff.compatible, false);
});

test('handleMcpRequest returns error for unknown tool name', async () => {
  const res = await handleMcpRequest({
    jsonrpc: '2.0',
    id: 9,
    method: 'tools/call',
    params: { name: 'does_not_exist', arguments: {} },
  });
  assert.equal(res.error.code, -32601);
});

test('CLI benchmark subcommand exits 0 and emits valid JSON metrics', () => {
  const out = execFileSync(process.execPath, [path.join(rootDir, 'bin/sol-preflight.mjs'), 'benchmark', '--iterations', '50'], {
    encoding: 'utf8',
  });
  const parsed = JSON.parse(out);
  assert.equal(parsed.iterations, 50);
  assert.ok(parsed.audit.idlsPerSec > 0);
  assert.ok(parsed.diff.pairsPerSec > 0);
});
