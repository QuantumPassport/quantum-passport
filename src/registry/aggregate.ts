import type { ParsedMemo } from "../pq/commitment.js";

/** A passport as the registry derives it from public chain data. */
export interface PassportEntry {
  /** Order of the wallet's first valid commitment on its chain (1-based). */
  number: number;
  wallet: string;
  /** Latest committed Merkle root (base58). */
  root: string;
  keySet: number;
  /** Transaction id of the latest commitment. */
  signature: string;
  /** Slot (Solana) or block number / height (Ethereum, Bitcoin) of the latest commitment. */
  slot: number;
  blockTime: number | null;
  firstSignature: string;
  firstBlockTime: number | null;
  commits: number;
  revoked: boolean;
}

/** One verified registry transaction. */
export interface CommitEvent {
  /** Address that sent the transaction and holds the passport. */
  holder: string;
  memo: ParsedMemo;
  /** Transaction id. */
  signature: string;
  /** Block number / height. */
  slot: number;
  /** Unix seconds. */
  blockTime: number | null;
}

export interface RegistryTotals {
  total: number;
  active: number;
  entries: PassportEntry[];
  recent: PassportEntry[];
}

/** A chain's registry at one moment. `truncated` is true when the history was longer than the pages read. */
export interface ChainRegistrySnapshot<C extends string> extends RegistryTotals {
  chain: C;
  beacon: string;
  updatedAt: number;
  truncated: boolean;
}

/** Number of passports listed in `recent`. */
export const RECENT_LIMIT = 8;

/**
 * Fold events, already in chain order, into passports with the same rules as the Solana registry:
 * the first valid commit assigns the passport number; later commits update root, key set, signature, slot and
 * time and count up `commits`; a revoke marks the passport revoked (and is ignored before any commit);
 * a later commit clears the revocation.
 */
export function aggregateCommitEvents(events: Iterable<CommitEvent>): RegistryTotals {
  const byHolder = new Map<string, PassportEntry>();
  let counter = 0;
  for (const { holder, memo, signature, slot, blockTime } of events) {
    const existing = byHolder.get(holder);
    if (memo.kind === "revoke") {
      if (existing) existing.revoked = true;
      continue;
    }
    if (existing) {
      Object.assign(existing, {
        root: memo.root,
        keySet: memo.keySet,
        signature,
        slot,
        blockTime,
        commits: existing.commits + 1,
        revoked: false,
      });
    } else {
      counter += 1;
      byHolder.set(holder, {
        number: counter,
        wallet: holder,
        root: memo.root,
        keySet: memo.keySet,
        signature,
        slot,
        blockTime,
        firstSignature: signature,
        firstBlockTime: blockTime,
        commits: 1,
        revoked: false,
      });
    }
  }

  const entries = [...byHolder.values()].sort((a, b) => a.number - b.number);
  const recent = [...entries].sort((a, b) => b.slot - a.slot).slice(0, RECENT_LIMIT);
  return { total: entries.length, active: entries.filter((e) => !e.revoked).length, entries, recent };
}
