import fs from 'node:fs';
import readline from 'node:readline';
import { auditIdl, diffIdls } from './idl-auditor.mjs';
import { estimatePreflightFees, DEFAULT_RPC_URL } from './rpc-preflight.mjs';

const SERVER_INFO = {
  name: 'sol-preflight',
  version: '0.1.0',
};

export const MCP_TOOLS = [
  {
    name: 'sol_audit_idl',
    description: 'Statically audit an Anchor IDL (v0.29 or v0.30+) for missing signers, unconstrained mutable accounts, and discriminator collisions.',
    inputSchema: {
      type: 'object',
      properties: {
        idl: { type: 'object', description: 'Parsed Anchor IDL JSON object.' },
        idlPath: { type: 'string', description: 'Optional local path to an Anchor IDL JSON file.' },
      },
    },
  },
  {
    name: 'sol_diff_idl',
    description: 'Compare two Anchor IDLs (old vs new) to detect breaking instruction, argument, signer, or Borsh state layout changes.',
    inputSchema: {
      type: 'object',
      required: ['oldIdl', 'newIdl'],
      properties: {
        oldIdl: { type: 'object', description: 'Baseline Anchor IDL JSON object.' },
        newIdl: { type: 'object', description: 'Candidate upgraded Anchor IDL JSON object.' },
      },
    },
  },
  {
    name: 'sol_fee_estimate',
    description: 'Fetch live Solana RPC slot, health, rent-exemption minimum, and p50/p75/p90 priority fees.',
    inputSchema: {
      type: 'object',
      properties: {
        rpcUrl: { type: 'string', description: 'Solana RPC endpoint (defaults to Devnet).' },
        sampleByteLength: { type: 'number', description: 'Account byte length for rent-exemption query (default 165).' },
      },
    },
  },
];

export async function handleMcpRequest(msg, deps = {}) {
  const { id, method, params = {} } = msg;
  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }
  if (method === 'notifications/initialized') {
    return null;
  }
  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS },
    };
  }
  if (method === 'tools/call') {
    const toolName = params.name;
    const args = params.arguments ?? {};
    try {
      let data;
      if (toolName === 'sol_audit_idl') {
        const idl = args.idl ?? JSON.parse(fs.readFileSync(args.idlPath, 'utf8'));
        data = auditIdl(idl);
      } else if (toolName === 'sol_diff_idl') {
        data = diffIdls(args.oldIdl, args.newIdl);
      } else if (toolName === 'sol_fee_estimate') {
        data = await (deps.estimateFees ?? estimatePreflightFees)({
          rpcUrl: args.rpcUrl ?? DEFAULT_RPC_URL,
          sampleByteLength: args.sampleByteLength ?? 165,
        });
      } else {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown tool: ${toolName}` },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: String(err.message ?? err) }],
          isError: true,
        },
      };
    }
  }
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export function startMcpStdioServer(input = process.stdin, output = process.stdout) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`);
      return;
    }
    const response = await handleMcpRequest(parsed);
    if (response) {
      output.write(`${JSON.stringify(response)}\n`);
    }
  });
  return rl;
}
