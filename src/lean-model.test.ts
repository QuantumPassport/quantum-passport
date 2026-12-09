import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import { aggregateCommitEvents, type CommitEvent } from "./registry/aggregate.js";
import { SCHEMES } from "./pq/schemes.js";

/**
 * The Lean proofs in lean/ are about a model of this code. These tests tie the two together: the constants in the
 * model are the constants in the code, and the registry histories checked in lean/QuantumPassport/Examples.lean give
 * the same results here.
 */

const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
const leanCommitment = read("../lean/QuantumPassport/Commitment.lean");
const leanLowS = read("../lean/QuantumPassport/LowS.lean");

function leanBytes(name: string): number[] {
  const match = new RegExp(String.raw`def ${name} : Bytes := \[([^\]]*)\]`).exec(leanCommitment);
  if (!match) throw new Error(`${name} not found in Commitment.lean`);
  return match[1].split(",").map((b) => Number(b.trim()));
}

function leanNat(source: string, name: string): bigint {
  const match = new RegExp(String.raw`def ${name} : \w+ := (0x[0-9a-f]+|\d+)`).exec(source);
  if (!match) throw new Error(`${name} not found`);
  return BigInt(match[1]);
}

describe("Lean model constants", () => {
  it("uses the commitment tags from src/pq/commitment.ts", () => {
    const ts = read("./pq/commitment.ts");
    const tags = [...ts.matchAll(/const \w+_TAG = utf8ToBytes\("([^"]+)"\)/g)].map((m) => m[1]);
    expect(tags).toEqual(["QPASS-LEAF-v1", "QPASS-NODE-v1"]);
    expect(leanBytes("leafTag")).toEqual([...utf8ToBytes(tags[0])]);
    expect(leanBytes("nodeTag")).toEqual([...utf8ToBytes(tags[1])]);
  });

  it("uses the scheme ids from src/pq/schemes.ts", () => {
    expect(leanNat(leanCommitment, "mldsa44Id")).toBe(BigInt(SCHEMES.find((s) => s.key === "mldsa44")!.id));
    expect(leanNat(leanCommitment, "slhdsa128sId")).toBe(BigInt(SCHEMES.find((s) => s.key === "slhdsa128s")!.id));
  });

  it("uses the secp256k1 order from src/pq/derive.ts", () => {
    const match = /const SECP256K1_N = (0x[0-9a-f]+)n;/.exec(read("./pq/derive.ts"));
    expect(match).not.toBeNull();
    expect(leanNat(leanLowS, "n")).toBe(BigInt(match![1]));
  });
});

describe("Lean registry examples", () => {
  const commit = (holder: number, keySet: number, root: number): CommitEvent => ({
    holder: String(holder),
    memo: { kind: "commit", keySet, root: String(root) },
    signature: `tx${holder}-${root}`,
    slot: 0,
    blockTime: null,
  });
  const revoke = (holder: number): CommitEvent => ({
    holder: String(holder),
    memo: { kind: "revoke" },
    signature: `tx${holder}-revoke`,
    slot: 0,
    blockTime: null,
  });
  const view = (events: CommitEvent[]) =>
    aggregateCommitEvents(events).entries.map((e) => [
      e.number,
      Number(e.wallet),
      Number(e.root),
      e.keySet,
      e.commits,
      e.revoked,
    ]);

  it("matches the first example", () => {
    expect(view([revoke(7), commit(5, 1, 100), commit(7, 1, 200), commit(5, 2, 300), revoke(5), commit(9, 1, 400)])).toEqual([
      [1, 5, 300, 2, 2, true],
      [2, 7, 200, 1, 1, false],
      [3, 9, 400, 1, 1, false],
    ]);
  });

  it("matches the second example", () => {
    expect(view([commit(5, 1, 100), commit(7, 1, 200), revoke(5), commit(5, 1, 500)])).toEqual([
      [1, 5, 500, 1, 2, false],
      [2, 7, 200, 1, 1, false],
    ]);
  });

  it("matches the third example", () => {
    expect(view([revoke(1), revoke(2)])).toEqual([]);
  });
});
