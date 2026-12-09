import { toChecksumAddress } from "../ethereum/address.js";
import { calldataToMemo, ETH_REGISTRY_BEACON } from "../ethereum/beacon.js";
import { parseMemo } from "../pq/commitment.js";
import { aggregateCommitEvents, type ChainRegistrySnapshot, type CommitEvent, type PassportEntry, type RegistryTotals } from "./aggregate.js";
import { fetchJson } from "./http.js";

/**
 * The fields of a Blockscout API v2 transaction the registry reads, as returned by
 * `/addresses/{hash}/transactions` (checked against eth.blockscout.com). Pending transactions are listed
 * first, with `status`, `block_number`, `position` and `timestamp` set to null.
 */
export interface BlockscoutTx {
  hash: string;
  block_number: number | null;
  /** Index of the transaction in its block. */
  position: number | null;
  /** ISO 8601, e.g. "2026-12-05T22:20:47.000000Z". */
  timestamp: string | null;
  /** "ok" or "error" once mined. */
  status: string | null;
  /** "success", "pending", "awaiting_internal_transactions" or an error message. */
  result?: string | null;
  /** Calldata as 0x-prefixed hex ("0x" for a plain transfer). */
  raw_input?: string | null;
  from?: { hash?: string | null } | null;
  /** null for contract creations. */
  to?: { hash?: string | null } | null;
}

interface BlockscoutPage {
  items?: BlockscoutTx[];
  next_page_params?: Record<string, string | number | boolean | null> | null;
}

export type EthRegistrySnapshot = ChainRegistrySnapshot<"eth">;

/** Keyless public Blockscout API v2 for Ethereum mainnet. */
export const DEFAULT_BLOCKSCOUT_API = "https://eth.blockscout.com/api/v2";

export interface EthRegistryOptions {
  /** Blockscout API v2 base URL (Ethereum mainnet by default; use the Sepolia instance to read test registrations). */
  blockscoutApi?: string;
  /** Pages of beacon transactions to read before giving up (default 10). */
  maxPages?: number;
}

function unixSeconds(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}

function succeeded(tx: BlockscoutTx) {
  return tx.status === "ok" || (tx.status == null && tx.result === "success");
}

/**
 * Registry passports from Blockscout transactions (any order; duplicates are ignored). Keeps successful,
 * mined transactions sent to `beacon` (compared case-insensitively) whose calldata is a QPASS1 memo;
 * the sender, checksummed, holds the passport. Applied in block order, then position in the block.
 */
export function aggregateEthTxs(rawItems: readonly BlockscoutTx[], beacon: string = ETH_REGISTRY_BEACON): RegistryTotals {
  const target = beacon.toLowerCase();
  const seen = new Set<string>();
  const valid: { block: number; position: number; event: CommitEvent }[] = [];
  for (const tx of rawItems) {
    if (!tx || typeof tx.hash !== "string") continue;
    const hash = tx.hash.toLowerCase();
    if (seen.has(hash) || !succeeded(tx) || typeof tx.block_number !== "number") continue;
    if (tx.to?.hash?.toLowerCase() !== target) continue;
    const memo = parseMemo(calldataToMemo(tx.raw_input ?? ""));
    if (!memo) continue;
    let holder: string;
    try {
      holder = toChecksumAddress(tx.from?.hash ?? "");
    } catch {
      continue;
    }
    seen.add(hash);
    valid.push({
      block: tx.block_number,
      position: tx.position ?? 0,
      event: { holder, memo, signature: tx.hash, slot: tx.block_number, blockTime: unixSeconds(tx.timestamp) },
    });
  }
  valid.sort((a, b) => a.block - b.block || a.position - b.position);
  return aggregateCommitEvents(valid.map((v) => v.event));
}

/** Transactions sent to the beacon, newest first, following `next_page_params` for up to `maxPages` pages. */
async function fetchBeaconTxs(api: string, maxPages: number): Promise<{ items: BlockscoutTx[]; truncated: boolean }> {
  const items: BlockscoutTx[] = [];
  let cursor: BlockscoutPage["next_page_params"] = null;
  for (let page = 0; page < maxPages; page++) {
    const url = new URL(`${api}/addresses/${ETH_REGISTRY_BEACON}/transactions`);
    url.searchParams.set("filter", "to");
    // Null cursor fields (e.g. block_number while paging through pending transactions) must be left out:
    // Blockscout rejects them as strings.
    for (const [key, value] of Object.entries(cursor ?? {})) {
      if (value !== null && value !== undefined) url.searchParams.set(key, String(value));
    }
    let body: BlockscoutPage;
    try {
      body = await fetchJson<BlockscoutPage>(url.toString(), { timeoutMs: 15_000 });
    } catch (error) {
      throw new Error(`Ethereum registry unavailable (${(error as Error).message})`);
    }
    const batch = Array.isArray(body?.items) ? body.items : [];
    items.push(...batch);
    cursor = body?.next_page_params ?? null;
    if (!cursor || batch.length === 0) return { items, truncated: false };
  }
  return { items, truncated: true };
}

/** Current state of the passport registry on Ethereum, read from Blockscout. */
export async function getEthRegistrySnapshot(opts: EthRegistryOptions = {}): Promise<EthRegistrySnapshot> {
  const api = (opts.blockscoutApi ?? DEFAULT_BLOCKSCOUT_API).trim().replace(/\/+$/, "");
  const { items, truncated } = await fetchBeaconTxs(api, opts.maxPages ?? 10);
  const { total, active, entries, recent } = aggregateEthTxs(items, ETH_REGISTRY_BEACON);
  return {
    chain: "eth",
    beacon: ETH_REGISTRY_BEACON,
    total,
    active,
    entries,
    recent,
    updatedAt: Math.floor(Date.now() / 1000),
    truncated,
  };
}

/** Passport held by an Ethereum address (matched case-insensitively), or null. */
export async function getEthPassport(address: string, opts: EthRegistryOptions = {}): Promise<PassportEntry | null> {
  const snapshot = await getEthRegistrySnapshot(opts);
  const wanted = address.trim().toLowerCase();
  return snapshot.entries.find((e) => e.wallet.toLowerCase() === wanted) ?? null;
}
