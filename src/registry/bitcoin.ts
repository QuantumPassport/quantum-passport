import { BTC_REGISTRY_BEACON, opReturnMemo } from "../bitcoin/beacon.js";
import { parseMemo } from "../pq/commitment.js";
import { aggregateCommitEvents, type ChainRegistrySnapshot, type CommitEvent, type PassportEntry, type RegistryTotals } from "./aggregate.js";
import { fetchJson } from "./http.js";

/** The fields of an Esplora transaction the registry reads (same shape on blockstream.info and mempool.space). */
export interface EsploraTx {
  txid: string;
  status: { confirmed: boolean; block_height?: number | null; block_time?: number | null; block_hash?: string | null };
  /** `prevout` is null for coinbase inputs. */
  vin: { prevout?: { scriptpubkey_address?: string | null } | null; is_coinbase?: boolean }[];
  /** OP_RETURN outputs have `scriptpubkey_type` "op_return" and no `scriptpubkey_address`. */
  vout: { scriptpubkey: string; scriptpubkey_type?: string; scriptpubkey_address?: string | null; value?: number }[];
}

export type BtcRegistrySnapshot = ChainRegistrySnapshot<"btc">;

/** Keyless public Esplora APIs, tried in order. */
export const DEFAULT_ESPLORA_URLS = ["https://blockstream.info/api", "https://mempool.space/api"];

export interface BtcRegistryOptions {
  /** Esplora-compatible API base URLs, tried in order until one answers. */
  esploraUrls?: string[];
  /** Pages of 25 beacon transactions to read before giving up (default 20). */
  maxPages?: number;
}

const PAGE_SIZE = 25;

/** Bech32 addresses are case-insensitive (canonically lowercase); Base58 addresses are not. */
function normalizeAddress(address: string | null | undefined): string {
  const value = (address ?? "").trim();
  return /^bc1/i.test(value) ? value.toLowerCase() : value;
}

/**
 * Registry passports from Esplora transactions (any order; duplicates are ignored). Keeps confirmed
 * transactions with an output paying `beacon` and an OP_RETURN output carrying a QPASS1 memo; the address
 * spent by the first input holds the passport. Applied in order of block height, block time, then txid.
 */
export function aggregateBtcTxs(txs: readonly EsploraTx[], beacon: string): RegistryTotals {
  const target = normalizeAddress(beacon);
  const seen = new Set<string>();
  const valid: { height: number; time: number; txid: string; event: CommitEvent }[] = [];
  for (const tx of txs) {
    if (!tx || typeof tx.txid !== "string" || seen.has(tx.txid)) continue;
    const height = tx.status?.block_height;
    if (!tx.status?.confirmed || typeof height !== "number") continue;
    const outputs = Array.isArray(tx.vout) ? tx.vout : [];
    if (!outputs.some((o) => normalizeAddress(o?.scriptpubkey_address) === target)) continue;
    let memoText: string | null = null;
    for (const output of outputs) {
      memoText = typeof output?.scriptpubkey === "string" ? opReturnMemo(output.scriptpubkey) : null;
      if (memoText) break;
    }
    const memo = parseMemo(memoText);
    if (!memo) continue;
    const holder = normalizeAddress(tx.vin?.[0]?.prevout?.scriptpubkey_address);
    if (!holder) continue;
    seen.add(tx.txid);
    const blockTime = typeof tx.status.block_time === "number" ? tx.status.block_time : null;
    valid.push({
      height,
      time: blockTime ?? 0,
      txid: tx.txid,
      event: { holder, memo, signature: tx.txid, slot: height, blockTime },
    });
  }
  valid.sort((a, b) => a.height - b.height || a.time - b.time || (a.txid < b.txid ? -1 : a.txid > b.txid ? 1 : 0));
  return aggregateCommitEvents(valid.map((v) => v.event));
}

/** GET from the first Esplora base that answers. */
async function esploraGet<T>(bases: string[], path: string): Promise<T> {
  let lastError: unknown;
  for (const base of bases) {
    try {
      return await fetchJson<T>(`${base}${path}`, { timeoutMs: 10_000 });
    } catch (error) {
      lastError = error;
    }
  }
  throw new Error(`Bitcoin registry unavailable (${(lastError as Error | undefined)?.message ?? "no Esplora URL configured"})`);
}

/** Confirmed transactions of the beacon, newest first, 25 per page, for up to `maxPages` pages. */
async function fetchBeaconTxs(bases: string[], maxPages: number): Promise<{ txs: EsploraTx[]; truncated: boolean }> {
  const txs: EsploraTx[] = [];
  let lastTxid: string | undefined;
  for (let page = 0; page < maxPages; page++) {
    const batch = await esploraGet<EsploraTx[]>(bases, `/address/${BTC_REGISTRY_BEACON}/txs/chain${lastTxid ? `/${lastTxid}` : ""}`);
    if (!Array.isArray(batch)) throw new Error("Bitcoin registry unavailable (unexpected response)");
    txs.push(...batch);
    if (batch.length < PAGE_SIZE) return { txs, truncated: false };
    lastTxid = batch[batch.length - 1].txid;
  }
  return { txs, truncated: true };
}

/** Current state of the passport registry on Bitcoin mainnet, read from Esplora. */
export async function getBtcRegistrySnapshot(opts: BtcRegistryOptions = {}): Promise<BtcRegistrySnapshot> {
  const bases = (opts.esploraUrls ?? DEFAULT_ESPLORA_URLS).map((url) => url.trim().replace(/\/+$/, "")).filter(Boolean);
  const { txs, truncated } = await fetchBeaconTxs(bases, opts.maxPages ?? 20);
  const { total, active, entries, recent } = aggregateBtcTxs(txs, BTC_REGISTRY_BEACON);
  return {
    chain: "btc",
    beacon: BTC_REGISTRY_BEACON,
    total,
    active,
    entries,
    recent,
    updatedAt: Math.floor(Date.now() / 1000),
    truncated,
  };
}

/** Passport held by a Bitcoin address (Bech32 matched case-insensitively), or null. */
export async function getBtcPassport(address: string, opts: BtcRegistryOptions = {}): Promise<PassportEntry | null> {
  const snapshot = await getBtcRegistrySnapshot(opts);
  const wanted = normalizeAddress(address);
  return snapshot.entries.find((e) => normalizeAddress(e.wallet) === wanted) ?? null;
}
