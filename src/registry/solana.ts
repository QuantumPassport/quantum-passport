import { parseMemo } from "../pq/commitment.js";
import { PROGRAM_IDS, REGISTRY_BEACON } from "../solana/constants.js";
import { mapLimit, rpc } from "../solana/rpc.js";
import { aggregateCommitEvents, type ChainRegistrySnapshot, type CommitEvent, type PassportEntry } from "./aggregate.js";

/** Keyless public Solana mainnet RPC. It is rate-limited: pass your own endpoint for anything beyond a quick check. */
export const DEFAULT_SOLANA_RPC = "https://api.mainnet-beta.solana.com";

export interface SolanaRegistryOptions {
  /** JSON-RPC endpoint of the cluster to read (mainnet by default). */
  rpcUrl?: string;
  /** Pages of 1,000 beacon signatures to read before giving up (default 5). */
  maxPages?: number;
  /** Transactions fetched in parallel (default 4). */
  concurrency?: number;
}

export type SolanaRegistrySnapshot = ChainRegistrySnapshot<"sol">;

interface SignatureInfo {
  signature: string;
  slot: number;
  err: unknown;
  memo: string | null;
  blockTime: number | null;
}

interface ParsedTx {
  slot: number;
  blockTime: number | null;
  meta: { err: unknown } | null;
  transaction: {
    message: {
      accountKeys: { pubkey: string; signer: boolean; writable: boolean }[];
      instructions: { programId: string; parsed?: unknown; program?: string }[];
    };
  };
}

async function fetchBeaconSignatures(rpcUrl: string, maxPages: number): Promise<{ sigs: SignatureInfo[]; truncated: boolean }> {
  const all: SignatureInfo[] = [];
  let before: string | undefined;
  for (let page = 0; page < maxPages; page++) {
    const batch = await rpc<SignatureInfo[]>(rpcUrl, "getSignaturesForAddress", [
      REGISTRY_BEACON,
      { limit: 1000, commitment: "confirmed", ...(before ? { before } : {}) },
    ]);
    all.push(...batch);
    if (batch.length < 1000) return { sigs: all, truncated: false };
    before = batch[batch.length - 1].signature;
  }
  return { sigs: all, truncated: true };
}

/**
 * A commitment counts only if the transaction succeeded, its fee payer signed it, it carries an SPL Memo, and it
 * references the registry beacon read-only. The fee payer holds the passport. Returns null for anything else.
 */
export function verifySolanaCommitTx(tx: ParsedTx, signature: string): CommitEvent | null {
  if (tx.meta?.err) return null;
  const { accountKeys, instructions } = tx.transaction.message;
  const feePayer = accountKeys[0];
  if (!feePayer?.signer) return null;
  const memoIx = instructions.find((ix) => ix.programId === PROGRAM_IDS.memo && typeof ix.parsed === "string");
  const referencesBeacon = accountKeys.some((k) => k.pubkey === REGISTRY_BEACON && !k.writable && !k.signer);
  if (!memoIx || !referencesBeacon) return null;
  const memo = parseMemo(memoIx.parsed as string);
  if (!memo) return null;
  return { holder: feePayer.pubkey, memo, signature, slot: tx.slot, blockTime: tx.blockTime };
}

/**
 * Read the passport registry from a Solana cluster: list every transaction that references the beacon, verify each
 * one, then number passports in chain order with the shared rules in `aggregateCommitEvents`.
 */
export async function getSolanaRegistrySnapshot(opts: SolanaRegistryOptions = {}): Promise<SolanaRegistrySnapshot> {
  const rpcUrl = opts.rpcUrl ?? DEFAULT_SOLANA_RPC;
  const { sigs, truncated } = await fetchBeaconSignatures(rpcUrl, opts.maxPages ?? 5);
  // RPC returns newest first; process oldest first so numbering is chronological.
  const candidates = sigs.filter((s) => !s.err && parseMemo(s.memo)).reverse();

  const events = await mapLimit(candidates, opts.concurrency ?? 4, async (sig) => {
    const tx = await rpc<ParsedTx | null>(rpcUrl, "getTransaction", [
      sig.signature,
      { encoding: "jsonParsed", commitment: "confirmed", maxSupportedTransactionVersion: 0 },
    ]);
    return tx ? verifySolanaCommitTx(tx, sig.signature) : null;
  });

  const { total, active, entries, recent } = aggregateCommitEvents(events.filter((e): e is CommitEvent => e !== null));
  return { chain: "sol", beacon: REGISTRY_BEACON, total, active, entries, recent, updatedAt: Math.floor(Date.now() / 1000), truncated };
}

/** Passport held by a Solana wallet, or null. */
export async function getSolanaPassport(wallet: string, opts: SolanaRegistryOptions = {}): Promise<PassportEntry | null> {
  const snapshot = await getSolanaRegistrySnapshot(opts);
  return snapshot.entries.find((e) => e.wallet === wallet.trim()) ?? null;
}
