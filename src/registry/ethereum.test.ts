import { afterEach, describe, expect, it, vi } from "vitest";
import { toBase58 } from "../encoding.js";
import { ETH_REGISTRY_BEACON, memoToCalldata } from "../ethereum/beacon.js";
import { commitMemo, REVOKE_MEMO } from "../pq/commitment.js";
import { aggregateEthTxs, getEthPassport, getEthRegistrySnapshot, type BlockscoutTx } from "./ethereum.js";

const OPTS = { blockscoutApi: "https://blockscout.test/api/v2" };
const getEthPassportWith = (address: string) => getEthPassport(address, OPTS);

const A = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const B = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359";
const C = "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB";
const D = "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb";
const E = "0x52908400098527886E0F7030069857D2E4169EE7";

const root = (n: number) => toBase58(new Uint8Array(32).fill(n));
const timeOf = (block: number) => Date.UTC(2026, 11, 1) / 1000 + (block - 100) * 12;

/** A mined, successful transaction to the beacon in Blockscout's API v2 shape. */
function tx(from: string, memo: string, block: number, position: number, overrides: Partial<BlockscoutTx> = {}): BlockscoutTx {
  return {
    hash: `0x${block.toString(16).padStart(8, "0")}${position.toString(16).padStart(4, "0")}${"ab".repeat(26)}`,
    block_number: block,
    position,
    // Blockscout uses microsecond precision, e.g. "2026-12-05T22:20:47.000000Z".
    timestamp: new Date(timeOf(block) * 1000).toISOString().replace("Z", "000Z"),
    status: "ok",
    result: "success",
    raw_input: memoToCalldata(memo),
    from: { hash: from },
    to: { hash: ETH_REGISTRY_BEACON },
    ...overrides,
  };
}

const a1 = tx(A, commitMemo(root(1), 1), 100, 5);
const b1 = tx(B, commitMemo(root(2), 1), 100, 9);
const c1 = tx(C, commitMemo(root(3), 1), 101, 0);
const a2 = tx(A, commitMemo(root(4), 2), 102, 1);
const bRevoke = tx(B, REVOKE_MEMO, 103, 0);
const cRevoke = tx(C, REVOKE_MEMO, 104, 0);
const c2 = tx(C, commitMemo(root(5), 1), 105, 0);
const dEarlyRevoke = tx(D, REVOKE_MEMO, 99, 0);
// Lowercase sender and beacon: the holder is still checksummed and the beacon still matches.
const e1 = tx(E.toLowerCase(), commitMemo(root(6), 1), 107, 3, { to: { hash: ETH_REGISTRY_BEACON.toLowerCase() } });

const dCommit = commitMemo(root(7), 1);
const pending = tx(D, dCommit, 0, 0, {
  hash: `0x${"01".repeat(32)}`,
  block_number: null,
  position: null,
  timestamp: null,
  status: null,
  result: "pending",
});
const noise: BlockscoutTx[] = [
  pending,
  tx(D, dCommit, 106, 0, { status: "error", result: "Reverted" }),
  tx(D, dCommit, 106, 1, { status: "error", result: "awaiting_internal_transactions" }),
  tx(D, dCommit, 106, 2, { to: { hash: A } }),
  tx(D, dCommit, 106, 3, { to: null }),
  tx(D, "", 106, 4, { raw_input: "0x" }),
  tx(D, "hello", 106, 5),
  tx("not-an-address", dCommit, 106, 6),
];

// Newest first, as Blockscout lists them, with a duplicate.
const apiOrder = [e1, ...noise, c2, cRevoke, bRevoke, a2, c1, b1, a1, a1, dEarlyRevoke];

describe("aggregateEthTxs", () => {
  it("numbers passports by first commit and applies updates and revocations", () => {
    const result = aggregateEthTxs(apiOrder);
    expect(result.entries.map((e) => [e.number, e.wallet])).toEqual([
      [1, A],
      [2, B],
      [3, C],
      [4, E],
    ]);
    expect(result.total).toBe(4);
    expect(result.active).toBe(3);

    expect(result.entries[0]).toEqual({
      number: 1,
      wallet: A,
      root: root(4),
      keySet: 2,
      signature: a2.hash,
      slot: 102,
      blockTime: timeOf(102),
      firstSignature: a1.hash,
      firstBlockTime: timeOf(100),
      commits: 2,
      revoked: false,
    });

    const [, b, c, e] = result.entries;
    expect(b).toMatchObject({ revoked: true, commits: 1, root: root(2), signature: b1.hash, slot: 100 });
    expect(c).toMatchObject({ revoked: false, commits: 2, root: root(5), signature: c2.hash, firstSignature: c1.hash, slot: 105 });
    expect(e).toMatchObject({ wallet: E, commits: 1, slot: 107, blockTime: timeOf(107) });

    expect(result.recent.map((r) => r.wallet)).toEqual([E, C, A, B]);
  });

  it("orders by block, then position, regardless of input order", () => {
    // In block 100, A (position 5) precedes B (position 9) even when B is listed first.
    const shuffled = [a1, b1, c1, a2, bRevoke, cRevoke, c2, e1, dEarlyRevoke, ...noise].reverse();
    expect(aggregateEthTxs(shuffled)).toEqual(aggregateEthTxs(apiOrder));
  });

  it("ignores pending, failed, misdirected and non-QPASS transactions", () => {
    expect(aggregateEthTxs([...noise, dEarlyRevoke])).toEqual({ total: 0, active: 0, entries: [], recent: [] });
  });

  it("matches only the given beacon", () => {
    // With A as the beacon, the only match is the memo D sent to A.
    expect(aggregateEthTxs(apiOrder, A).entries.map((e) => e.wallet)).toEqual([D]);
    expect(aggregateEthTxs(apiOrder, B).total).toBe(0);
  });
});

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function stubFetch(handler: (url: URL) => Response) {
  const calls: URL[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL) => {
      const url = new URL(String(input));
      calls.push(url);
      return handler(url);
    }),
  );
  return calls;
}

describe("getEthRegistrySnapshot", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  const page1 = {
    items: [e1, c2, cRevoke, bRevoke, pending],
    next_page_params: { block_number: 103, index: 0, items_count: 50, filter: "to", inserted_at: null, hash: null },
  };
  const page2 = { items: [a2, c1, b1, a1, dEarlyRevoke], next_page_params: null };

  it("follows next_page_params and aggregates every page", async () => {
    const calls = stubFetch((url) => jsonResponse(url.searchParams.has("block_number") ? page2 : page1));
    const snapshot = await getEthRegistrySnapshot(OPTS);

    expect(calls).toHaveLength(2);
    expect(`${calls[0].origin}${calls[0].pathname}`).toBe(`https://blockscout.test/api/v2/addresses/${ETH_REGISTRY_BEACON}/transactions`);
    expect(calls[0].search).toBe("?filter=to");
    expect(calls[1].searchParams.getAll("filter")).toEqual(["to"]);
    expect(calls[1].searchParams.get("block_number")).toBe("103");
    expect(calls[1].searchParams.get("index")).toBe("0");
    expect(calls[1].searchParams.get("items_count")).toBe("50");
    expect(calls[1].searchParams.has("inserted_at")).toBe(false);
    expect(calls[1].searchParams.has("hash")).toBe(false);

    expect(snapshot).toMatchObject({ chain: "eth", beacon: ETH_REGISTRY_BEACON, total: 4, active: 3, truncated: false });
    expect(Object.keys(snapshot)).toEqual(["chain", "beacon", "total", "active", "entries", "recent", "updatedAt", "truncated"]);
    expect(snapshot.entries.map((e) => e.wallet)).toEqual([A, B, C, E]);
    expect(snapshot.updatedAt).toBeGreaterThan(0);
  });

  it("finds a passport by address in any letter case", async () => {
    stubFetch((url) => jsonResponse(url.searchParams.has("block_number") ? page2 : page1));
    expect((await getEthPassportWith(A.toLowerCase()))?.number).toBe(1);
    expect((await getEthPassportWith(` ${E} `))?.number).toBe(4);
    expect(await getEthPassportWith(D)).toBeNull();
  });

  it("returns an empty registry for a beacon without transactions", async () => {
    stubFetch(() => jsonResponse({ items: [], next_page_params: null }));
    expect(await getEthRegistrySnapshot(OPTS)).toMatchObject({ total: 0, active: 0, entries: [], recent: [], truncated: false });
  });

  it("stops after 10 pages and flags the snapshot as truncated", async () => {
    const calls = stubFetch(() => jsonResponse({ items: [a1], next_page_params: { block_number: 1, index: 0 } }));
    const snapshot = await getEthRegistrySnapshot(OPTS);
    expect(calls).toHaveLength(10);
    expect(snapshot.truncated).toBe(true);
    expect(snapshot.total).toBe(1);
  });

  it("reports API failures", async () => {
    stubFetch(() => jsonResponse("Internal server error", 500));
    await expect(getEthRegistrySnapshot(OPTS)).rejects.toThrow("Ethereum registry unavailable (HTTP 500)");
  });
});
