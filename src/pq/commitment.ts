import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { toBase58, toHex } from "../encoding.js";
import type { PassportKeys } from "./derive.js";
import { SCHEMES } from "./schemes.js";

const LEAF_TAG = utf8ToBytes("QPASS-LEAF-v1");
const NODE_TAG = utf8ToBytes("QPASS-NODE-v1");

function u16be(n: number) {
  return new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
}

/** Domain-separated leaf: H("QPASS-LEAF-v1" || schemeId || len || publicKey). */
export function leafHash(schemeId: number, publicKey: Uint8Array): Uint8Array {
  return sha256(concatBytes(LEAF_TAG, new Uint8Array([schemeId]), u16be(publicKey.length), publicKey));
}

/** Binary Merkle root; an odd node is carried up unchanged. */
export function merkleRoot(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 0) throw new Error("No leaves");
  let level = leaves;
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(i + 1 < level.length ? sha256(concatBytes(NODE_TAG, level[i], level[i + 1])) : level[i]);
    }
    level = next;
  }
  return level[0];
}

export interface Commitment {
  root: Uint8Array;
  rootB58: string;
  leaves: { schemeId: number; name: string; leaf: Uint8Array }[];
}

/** 32-byte commitment to the passport's public keys — the same shape Solana's PQ Key Registry stores. */
export function passportCommitment(keys: Pick<PassportKeys, "mldsa44" | "slhdsa128s">): Commitment {
  const leaves = SCHEMES.map((scheme) => ({
    schemeId: scheme.id,
    name: scheme.name,
    leaf: leafHash(scheme.id, keys[scheme.key].publicKey),
  }));
  const root = merkleRoot(leaves.map((l) => l.leaf));
  return { root, rootB58: toBase58(root), leaves };
}

/** Human-friendly fingerprint, e.g. "7F3A 91C2 0D44 AB10". */
export function fingerprint(root: Uint8Array): string {
  return toHex(root.subarray(0, 8)).toUpperCase().match(/.{4}/g)!.join(" ");
}

export const MEMO_PREFIX = "QPASS1";
export const REVOKE_MEMO = `${MEMO_PREFIX}|revoke`;

/** On-chain memo for a commitment, e.g. "QPASS1|commit|ks1|<root base58>". */
export function commitMemo(rootB58: string, keySet: number) {
  return `${MEMO_PREFIX}|commit|ks${keySet}|${rootB58}`;
}

export type ParsedMemo = { kind: "commit"; keySet: number; root: string } | { kind: "revoke" };

const MEMO_RE = /QPASS1\|(commit\|ks(\d{1,3})\|([1-9A-HJ-NP-Za-km-z]{32,44})|revoke)(?![|\w])/;

/**
 * Parse a passport memo. Accepts raw memo text or the RPC's formatted memo field
 * (e.g. "[60] QPASS1|commit|..." with several memos joined by "; ").
 */
export function parseMemo(text: string | null | undefined): ParsedMemo | null {
  if (!text) return null;
  const match = MEMO_RE.exec(text);
  if (!match) return null;
  if (match[1] === "revoke") return { kind: "revoke" };
  const keySet = Number(match[2]);
  if (!Number.isInteger(keySet) || keySet < 1) return null;
  return { kind: "commit", keySet, root: match[3] };
}
