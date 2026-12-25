/**
 * Zero-dependency Solana JSON-RPC preflight client.
 * Uses native Node.js global `fetch` and supports injectable transport for deterministic tests.
 */

export const DEFAULT_RPC_URL = 'https://api.devnet.solana.com';

export function percentile(sortedValues, p) {
  if (!sortedValues.length) return 0;
  const idx = Math.min(sortedValues.length - 1, Math.max(0, Math.ceil((p / 100) * sortedValues.length) - 1));
  return sortedValues[idx];
}

export async function rpcCall(method, params = [], { rpcUrl = DEFAULT_RPC_URL, fetchImpl = globalThis.fetch, timeoutMs = 10000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method,
        params,
      }),
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`RPC HTTP ${res.status} on ${method}`);
    }
    const payload = await res.json();
    if (payload.error) {
      throw new Error(`RPC error (${payload.error.code}): ${payload.error.message}`);
    }
    return payload.result;
  } finally {
    clearTimeout(timer);
  }
}

export async function estimatePreflightFees(options = {}) {
  const { rpcUrl = DEFAULT_RPC_URL, sampleByteLength = 165 } = options;
  const start = performance.now();
  const [health, slot, rawFees, rentLamports] = await Promise.all([
    rpcCall('getHealth', [], options).catch((err) => `error:${err.message}`),
    rpcCall('getSlot', [{ commitment: 'confirmed' }], options),
    rpcCall('getRecentPrioritizationFees', [], options),
    rpcCall('getMinimumBalanceForRentExemption', [sampleByteLength], options),
  ]);
  const latencyMs = Number((performance.now() - start).toFixed(2));

  const fees = (Array.isArray(rawFees) ? rawFees : [])
    .map((entry) => Number(entry.prioritizationFee ?? 0))
    .filter((n) => Number.isFinite(n) && n >= 0)
    .sort((a, b) => a - b);

  return {
    rpcUrl,
    health,
    slot,
    latencyMs,
    sampleCount: fees.length,
    priorityFeeMicroLamportsPerCU: {
      min: fees[0] ?? 0,
      p50: percentile(fees, 50),
      p75: percentile(fees, 75),
      p90: percentile(fees, 90),
      max: fees[fees.length - 1] ?? 0,
    },
    rentExemption: {
      bytes: sampleByteLength,
      lamports: rentLamports,
      sol: Number((rentLamports / 1e9).toFixed(9)),
    },
  };
}
