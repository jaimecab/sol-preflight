import crypto from 'node:crypto';

const SENSITIVE_ACCOUNT_RE = /(authority|admin|owner|treasury|vault|config|mint_authority|freeze_authority|upgrade_authority|fee_collector|governance|operator)/i;

/**
 * Convert camelCase / PascalCase / kebab-case instruction name to snake_case
 * matching Anchor's discriminator derivation convention.
 */
export function toSnakeCase(name) {
  return String(name)
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[-\s]+/g, '_')
    .toLowerCase();
}

/**
 * Compute Anchor's 8-byte instruction discriminator: SHA-256("global:<snake_name>")[0..8].
 */
export function anchorDiscriminator(ixName) {
  const preimage = `global:${toSnakeCase(ixName)}`;
  return crypto.createHash('sha256').update(preimage, 'utf8').digest('hex').slice(0, 16);
}

/**
 * Flatten nested Anchor v0.29 / v0.30+ accounts (supports composite account groups).
 */
export function flattenAccounts(accounts = [], prefix = '') {
  const out = [];
  for (const acc of accounts) {
    if (Array.isArray(acc.accounts)) {
      const nextPrefix = prefix ? `${prefix}.${acc.name}` : acc.name;
      out.push(...flattenAccounts(acc.accounts, nextPrefix));
    } else {
      out.push({
        name: prefix ? `${prefix}.${acc.name}` : acc.name,
        rawName: acc.name,
        isMut: Boolean(acc.writable ?? acc.isMut),
        isSigner: Boolean(acc.signer ?? acc.isSigner),
        isOptional: Boolean(acc.optional ?? acc.isOptional),
        hasPda: Boolean(acc.pda),
        relations: Array.isArray(acc.relations) ? acc.relations : [],
        address: acc.address ?? null,
      });
    }
  }
  return out;
}

/**
 * Normalize an Anchor IDL (v0.29 or v0.30+) into a stable internal representation.
 */
export function normalizeIdl(idl) {
  if (!idl || typeof idl !== 'object') {
    throw new Error('IDL must be a JSON object');
  }
  const name = idl.metadata?.name ?? idl.name ?? 'unnamed_program';
  const version = idl.metadata?.version ?? idl.version ?? '0.0.0';
  const spec = idl.metadata?.spec ?? (Array.isArray(idl.instructions) && idl.instructions[0]?.discriminator ? '0.30+' : '0.29');

  const instructions = (idl.instructions ?? []).map((ix) => {
    const discHex = Array.isArray(ix.discriminator) && ix.discriminator.length === 8
      ? Buffer.from(ix.discriminator).toString('hex')
      : anchorDiscriminator(ix.name);
    return {
      name: ix.name,
      discriminator: discHex,
      accounts: flattenAccounts(ix.accounts ?? []),
      args: (ix.args ?? []).map((a) => ({
        name: a.name,
        type: normalizeType(a.type),
      })),
    };
  });

  // In Anchor 0.30+, account field structs live in `types` referenced by name.
  const typeMap = new Map();
  for (const t of idl.types ?? []) {
    typeMap.set(t.name, t.type);
  }

  const accounts = (idl.accounts ?? []).map((acc) => {
    const def = acc.type ?? typeMap.get(acc.name) ?? null;
    const fields = def?.kind === 'struct' && Array.isArray(def.fields)
      ? def.fields.map((f, idx) => ({
          index: idx,
          name: f.name ?? `field_${idx}`,
          type: normalizeType(f.type),
        }))
      : null;
    return { name: acc.name, fields };
  });

  const errors = (idl.errors ?? []).map((e) => ({
    code: e.code,
    name: e.name,
    msg: e.msg ?? '',
  }));

  return { name, version, spec, instructions, accounts, errors };
}

export function normalizeType(t) {
  if (typeof t === 'string') return t;
  if (t && typeof t === 'object') {
    if ('defined' in t) {
      return typeof t.defined === 'string' ? `defined(${t.defined})` : `defined(${t.defined?.name ?? 'unknown'})`;
    }
    if ('option' in t) return `option(${normalizeType(t.option)})`;
    if ('vec' in t) return `vec(${normalizeType(t.vec)})`;
    if ('array' in t && Array.isArray(t.array)) {
      return `array(${normalizeType(t.array[0])},${t.array[1]})`;
    }
    if ('coption' in t) return `coption(${normalizeType(t.coption)})`;
  }
  return JSON.stringify(t);
}

/**
 * Audit a single Anchor IDL for common privilege, signer, PDA, and discriminator risks.
 */
export function auditIdl(rawIdl) {
  const idl = normalizeIdl(rawIdl);
  const findings = [];
  const discOwners = new Map();

  for (const ix of idl.instructions) {
    // 1. Discriminator collision check
    const existing = discOwners.get(ix.discriminator);
    if (existing) {
      findings.push({
        rule: 'DISCRIMINATOR_COLLISION',
        severity: 'critical',
        instruction: ix.name,
        message: `Instruction "${ix.name}" collides on 8-byte discriminator 0x${ix.discriminator} with "${existing}".`,
      });
    } else {
      discOwners.set(ix.discriminator, ix.name);
    }

    const writableAccounts = ix.accounts.filter((a) => a.isMut);
    const signerAccounts = ix.accounts.filter((a) => a.isSigner);

    // 2. Writable instruction with zero signers
    if (writableAccounts.length > 0 && signerAccounts.length === 0) {
      findings.push({
        rule: 'MISSING_SIGNER_ON_MUT_IX',
        severity: 'critical',
        instruction: ix.name,
        accounts: writableAccounts.map((a) => a.name),
        message: `Instruction "${ix.name}" mutates ${writableAccounts.length} account(s) (${writableAccounts.map((a) => a.name).join(', ')}) with zero signer accounts.`,
      });
    }

    // 3. Sensitive account names lacking signer / PDA / relation constraints
    for (const acc of ix.accounts) {
      if (!SENSITIVE_ACCOUNT_RE.test(acc.rawName)) continue;

      if (/(authority|admin|owner|upgrade_authority|mint_authority|freeze_authority|operator)/i.test(acc.rawName) && !acc.isSigner && !acc.hasPda && acc.relations.length === 0 && !acc.address) {
        findings.push({
          rule: 'SENSITIVE_AUTHORITY_NOT_SIGNER',
          severity: 'high',
          instruction: ix.name,
          account: acc.name,
          message: `Account "${acc.name}" in "${ix.name}" looks privileged but is neither a signer, PDA, relation-constrained, nor fixed address.`,
        });
      }

      if (acc.isMut && /(vault|treasury|config|governance)/i.test(acc.rawName) && !acc.hasPda && acc.relations.length === 0 && !acc.isSigner) {
        findings.push({
          rule: 'UNCONSTRAINED_MUTABLE_STATE',
          severity: 'medium',
          instruction: ix.name,
          account: acc.name,
          message: `Mutable state account "${acc.name}" in "${ix.name}" lacks IDL PDA seeds or relations metadata; verify owner/has_one checks in program source.`,
        });
      }
    }

    // 4. Duplicate account names inside one instruction
    const seenAcc = new Set();
    for (const acc of ix.accounts) {
      if (seenAcc.has(acc.name)) {
        findings.push({
          rule: 'DUPLICATE_ACCOUNT_NAME',
          severity: 'medium',
          instruction: ix.name,
          account: acc.name,
          message: `Duplicate account name "${acc.name}" detected in "${ix.name}".`,
        });
      }
      seenAcc.add(acc.name);
    }

    // 5. Large unchecked numeric arg naming check (info-level hygiene)
    if (ix.args.some((a) => a.type === 'u64' || a.type === 'u128') && /(transfer|withdraw|drain|mint|burn)/i.test(ix.name)) {
      const hasSigner = signerAccounts.length > 0;
      if (!hasSigner) {
        findings.push({
          rule: 'VALUE_MOVEMENT_WITHOUT_SIGNER',
          severity: 'critical',
          instruction: ix.name,
          message: `Value-moving instruction "${ix.name}" accepts amount argument without any signer account.`,
        });
      }
    }
  }

  // 6. Duplicate error codes
  const seenErr = new Map();
  for (const err of idl.errors) {
    if (seenErr.has(err.code)) {
      findings.push({
        rule: 'DUPLICATE_ERROR_CODE',
        severity: 'low',
        message: `Duplicate error code ${err.code} shared by "${seenErr.get(err.code)}" and "${err.name}".`,
      });
    } else {
      seenErr.set(err.code, err.name);
    }
  }

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  }

  const riskScore = Math.min(100, counts.critical * 35 + counts.high * 20 + counts.medium * 8 + counts.low * 2);
  const verdict = counts.critical > 0 || counts.high > 0 ? 'FAIL' : counts.medium > 0 ? 'WARN' : 'PASS';

  return {
    program: idl.name,
    version: idl.version,
    spec: idl.spec,
    instructionCount: idl.instructions.length,
    accountStructCount: idl.accounts.length,
    verdict,
    riskScore,
    counts,
    findings,
  };
}

/**
 * Diff two Anchor IDLs (old -> new) to detect breaking wire/state upgrades.
 */
export function diffIdls(rawOld, rawNew) {
  const oldIdl = normalizeIdl(rawOld);
  const newIdl = normalizeIdl(rawNew);
  const changes = [];

  const oldIxMap = new Map(oldIdl.instructions.map((ix) => [ix.name, ix]));
  const newIxMap = new Map(newIdl.instructions.map((ix) => [ix.name, ix]));

  for (const [name, oldIx] of oldIxMap.entries()) {
    const newIx = newIxMap.get(name);
    if (!newIx) {
      changes.push({
        kind: 'INSTRUCTION_REMOVED',
        severity: 'breaking',
        target: name,
        message: `Instruction "${name}" was removed.`,
      });
      continue;
    }

    if (oldIx.discriminator !== newIx.discriminator) {
      changes.push({
        kind: 'DISCRIMINATOR_CHANGED',
        severity: 'breaking',
        target: name,
        message: `Discriminator for "${name}" changed from 0x${oldIx.discriminator} to 0x${newIx.discriminator}.`,
      });
    }

    // Argument layout check (Borsh is positional)
    const maxArgs = Math.max(oldIx.args.length, newIx.args.length);
    for (let i = 0; i < maxArgs; i++) {
      const oa = oldIx.args[i];
      const na = newIx.args[i];
      if (oa && !na) {
        changes.push({
          kind: 'ARG_REMOVED',
          severity: 'breaking',
          target: `${name}.args[${i}]`,
          message: `Argument "${oa.name}: ${oa.type}" removed from "${name}".`,
        });
      } else if (!oa && na) {
        changes.push({
          kind: 'ARG_ADDED',
          severity: 'breaking',
          target: `${name}.args[${i}]`,
          message: `New required argument "${na.name}: ${na.type}" added to "${name}".`,
        });
      } else if (oa.type !== na.type) {
        changes.push({
          kind: 'ARG_TYPE_CHANGED',
          severity: 'breaking',
          target: `${name}.args[${i}]`,
          message: `Argument "${oa.name}" type changed from "${oa.type}" to "${na.type}" in "${name}".`,
        });
      }
    }

    // Account layout check
    const maxAcc = Math.max(oldIx.accounts.length, newIx.accounts.length);
    for (let i = 0; i < maxAcc; i++) {
      const oa = oldIx.accounts[i];
      const na = newIx.accounts[i];
      if (oa && !na) {
        changes.push({
          kind: 'ACCOUNT_REMOVED',
          severity: 'breaking',
          target: `${name}.accounts[${i}]`,
          message: `Account "${oa.name}" removed from "${name}".`,
        });
      } else if (!oa && na) {
        changes.push({
          kind: 'ACCOUNT_ADDED',
          severity: na.isOptional ? 'warning' : 'breaking',
          target: `${name}.accounts[${i}]`,
          message: `Account "${na.name}" added to "${name}"${na.isOptional ? ' (optional)' : ' (required)'}.`,
        });
      } else {
        if (oa.name !== na.name) {
          changes.push({
            kind: 'ACCOUNT_REORDERED',
            severity: 'warning',
            target: `${name}.accounts[${i}]`,
            message: `Account position ${i} in "${name}" changed from "${oa.name}" to "${na.name}".`,
          });
        }
        if (!oa.isMut && na.isMut) {
          changes.push({
            kind: 'ACCOUNT_PRIVILEGE_ESCALATED',
            severity: 'breaking',
            target: `${name}.${na.name}`,
            message: `Account "${na.name}" in "${name}" changed from read-only to writable.`,
          });
        }
        if (!oa.isSigner && na.isSigner) {
          changes.push({
            kind: 'SIGNER_NOW_REQUIRED',
            severity: 'breaking',
            target: `${name}.${na.name}`,
            message: `Account "${na.name}" in "${name}" now requires a signer.`,
          });
        }
        if (oa.isSigner && !na.isSigner) {
          changes.push({
            kind: 'SIGNER_REMOVED',
            severity: 'warning',
            target: `${name}.${na.name}`,
            message: `Account "${na.name}" in "${name}" is no longer marked as signer — review authorization.`,
          });
        }
      }
    }
  }

  for (const name of newIxMap.keys()) {
    if (!oldIxMap.has(name)) {
      changes.push({
        kind: 'INSTRUCTION_ADDED',
        severity: 'safe',
        target: name,
        message: `New instruction "${name}" added.`,
      });
    }
  }

  // On-chain account struct Borsh layout compatibility
  const oldAccMap = new Map(oldIdl.accounts.map((a) => [a.name, a]));
  const newAccMap = new Map(newIdl.accounts.map((a) => [a.name, a]));

  for (const [name, oldAcc] of oldAccMap.entries()) {
    const newAcc = newAccMap.get(name);
    if (!newAcc) {
      changes.push({
        kind: 'STATE_ACCOUNT_REMOVED',
        severity: 'breaking',
        target: `accounts.${name}`,
        message: `Account struct "${name}" was removed (existing on-chain state orphaned).`,
      });
      continue;
    }
    if (!oldAcc.fields || !newAcc.fields) continue;
    const minLen = Math.min(oldAcc.fields.length, newAcc.fields.length);
    for (let i = 0; i < minLen; i++) {
      const of = oldAcc.fields[i];
      const nf = newAcc.fields[i];
      if (of.name !== nf.name || of.type !== nf.type) {
        changes.push({
          kind: 'STATE_FIELD_CHANGED',
          severity: 'breaking',
          target: `accounts.${name}.${of.name}`,
          message: `Field ${i} of "${name}" changed from "${of.name}: ${of.type}" to "${nf.name}: ${nf.type}" (breaks Borsh deserialization).`,
        });
      }
    }
    if (newAcc.fields.length > oldAcc.fields.length) {
      changes.push({
        kind: 'STATE_FIELD_APPENDED',
        severity: 'breaking',
        target: `accounts.${name}`,
        message: `Account struct "${name}" appended ${newAcc.fields.length - oldAcc.fields.length} field(s); existing accounts require migration/realloc.`,
      });
    } else if (newAcc.fields.length < oldAcc.fields.length) {
      changes.push({
        kind: 'STATE_FIELD_REMOVED',
        severity: 'breaking',
        target: `accounts.${name}`,
        message: `Account struct "${name}" removed ${oldAcc.fields.length - newAcc.fields.length} field(s) (breaks Borsh layout).`,
      });
    }
  }

  for (const name of newAccMap.keys()) {
    if (!oldAccMap.has(name)) {
      changes.push({
        kind: 'STATE_ACCOUNT_ADDED',
        severity: 'safe',
        target: `accounts.${name}`,
        message: `New account struct "${name}" added.`,
      });
    }
  }

  const counts = { breaking: 0, warning: 0, safe: 0 };
  for (const c of changes) counts[c.severity] = (counts[c.severity] ?? 0) + 1;

  const recommendedSemverBump = counts.breaking > 0
    ? 'major'
    : counts.warning > 0 || changes.some((c) => c.severity === 'safe')
      ? 'minor'
      : 'patch';

  return {
    program: newIdl.name,
    fromVersion: oldIdl.version,
    toVersion: newIdl.version,
    compatible: counts.breaking === 0,
    recommendedSemverBump,
    counts,
    changes,
  };
}
