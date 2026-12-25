# sol-preflight

**Zero-dependency Solana Anchor IDL security auditor, upgrade compatibility differ, live RPC fee estimator, and MCP server.**

Built with pure Node.js (`>=20`, 0 npm packages) so CI pipelines, local developers, and AI coding agents can catch privilege bugs, discriminator collisions, and breaking Borsh state upgrades **in 0.012 ms** before deploying to Solana.

```mermaid
flowchart LR
    IDL["Anchor IDL (v0.29 / v0.30+)"] --> Audit["sol-preflight audit\n(signer, PDA, discriminator)"]
    IDL --> Diff["sol-preflight diff\n(Borsh & ABI upgrade safety)"]
    RPC["Solana JSON-RPC\n(Devnet / Mainnet)"] --> Fees["sol-preflight fees\n(p50/p75/p90 CU + rent)"]
    Audit --> MCP["sol-preflight mcp\n(JSON-RPC stdio server)"]
    Diff --> MCP
    Fees --> MCP
```

## Quick Start (1 Command, 0 Installs)

```bash
# Audit an Anchor IDL for missing signers, collisions, and unconstrained mutable accounts
node bin/sol-preflight.mjs audit fixtures/vault-v1.json

# Diff two IDL versions for breaking wire / Borsh layout upgrades
node bin/sol-preflight.mjs diff fixtures/vault-v1.json fixtures/vault-v2.json

# Query live Solana Devnet slot, health, rent-exemption, and priority fees
node bin/sol-preflight.mjs fees --rpc https://api.devnet.solana.com

# Run as a stdio MCP server for AI agents
node bin/sol-preflight.mjs mcp

# Run test suite (12/12 passing) and reproducible benchmark
npm test
npm run benchmark
```

## Verified Output

### 1. Security Audit (`audit fixtures/vault-v1.json`)

```text
Program: treasury_vault v1.0.0 (spec 0.1.0)
Verdict: FAIL | Risk Score: 100/100 | Instructions: 3
Counts:  critical=3 high=1 medium=1 low=1
  [CRITICAL] MISSING_SIGNER_ON_MUT_IX: Instruction "emergency_withdraw" mutates 2 account(s) (vault, destination) with zero signer accounts.
  [HIGH] SENSITIVE_AUTHORITY_NOT_SIGNER: Account "admin" in "emergency_withdraw" looks privileged but is neither a signer, PDA, relation-constrained, nor fixed address.
  [MEDIUM] UNCONSTRAINED_MUTABLE_STATE: Mutable state account "vault" in "emergency_withdraw" lacks IDL PDA seeds or relations metadata; verify owner/has_one checks in program source.
  [CRITICAL] VALUE_MOVEMENT_WITHOUT_SIGNER: Value-moving instruction "emergency_withdraw" accepts amount argument without any signer account.
  [CRITICAL] DISCRIMINATOR_COLLISION: Instruction "update_config" collides on 8-byte discriminator 0x090a0b0c0d0e0f10 with "emergency_withdraw".
  [LOW] DUPLICATE_ERROR_CODE: Duplicate error code 6000 shared by "Unauthorized" and "VaultPaused".
```

### 2. Upgrade Compatibility Diff (`diff fixtures/vault-v1.json fixtures/vault-v2.json`)

```text
Program: treasury_vault (1.0.0 -> 1.1.0)
Compatible: false | Recommended Bump: major
Counts:     breaking=5 warning=0 safe=1
  [BREAKING] ARG_TYPE_CHANGED: Argument "fee_bps" type changed from "u16" to "u32" in "initialize_vault".
  [BREAKING] ARG_ADDED: New required argument "guardian: pubkey" added to "initialize_vault".
  [BREAKING] SIGNER_NOW_REQUIRED: Account "admin" in "emergency_withdraw" now requires a signer.
  [BREAKING] INSTRUCTION_REMOVED: Instruction "update_config" was removed.
  [SAFE] INSTRUCTION_ADDED: New instruction "pause_vault" added.
  [BREAKING] STATE_FIELD_APPENDED: Account struct "VaultState" appended 1 field(s); existing accounts require migration/realloc.
```

### 3. Live Solana Devnet Preflight (`fees --rpc https://api.devnet.solana.com`)

```text
RPC:     https://api.devnet.solana.com (health=ok, latency=244.73ms)
Slot:    537075545 | Samples: 150
Fees:    p50=0 p75=0 p90=0 microLamports/CU
Rent:    754475 lamports (0.000754475 SOL) for 165 bytes
```

### 4. Reproducible Performance Benchmark (`node scripts/benchmark.mjs`, Node v26.13.1, 500 iterations)

| Operation | Total (500 runs) | Avg Latency | Throughput |
|---|---:|---:|---:|
| `auditIdl` | 6.02 ms | **0.0120 ms/IDL** | **83,066 IDLs/sec** |
| `diffIdls` | 6.23 ms | **0.0125 ms/pair** | **80,262 pairs/sec** |

## MCP Tools Exposed (`sol-preflight mcp`)

| Tool | Purpose |
|---|---|
| `sol_audit_idl` | Audits an Anchor IDL JSON object or file path and returns structured severity counts & risk score |
| `sol_diff_idl` | Compares old vs. new Anchor IDL and recommends `patch` / `minor` / `major` bump |
| `sol_fee_estimate` | Fetches live Solana RPC health, slot, rent exemption, and priority fee percentiles |

## License

MIT — open source public good for the Solana developer ecosystem.
