import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { BTC_REGISTRY_BEACON, btcBeaconWitnessScript } from "../bitcoin/beacon.js";
import { toBase58 } from "../encoding.js";
import { commitMemo, REVOKE_MEMO } from "../pq/commitment.js";
import { aggregateBtcTxs, getBtcPassport, getBtcRegistrySnapshot, type EsploraTx } from "./bitcoin.js";

const OPTS = { esploraUrls: ["https://esplora-a.test/api", "https://esplora-b.test/api"] };
const getBtcPassportWith = (address: string) => getBtcPassport(address, OPTS);

const H1 = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
const H2 = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
const H3 = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
const H4 = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";

const root = (n: number) => toBase58(new Uint8Array(32).fill(n));
const id = (n: number) => n.toString(16).padStart(64, "0");
const timeOf = (height: number) => 1_796_000_000 + (height - 800_000) * 600;

function opReturn(text: string) {
  const bytes = utf8ToBytes(text);
  return bytesToHex(concatBytes(Uint8Array.of(0x6a, bytes.length), bytes));
}

const beaconOutput: EsploraTx["vout"][number] = {
  scriptpubkey: `0020${bytesToHex(sha256(btcBeaconWitnessScript()))}`,
  scriptpubkey_type: "v0_p2wsh",
  scriptpubkey_address: BTC_REGISTRY_BEACON,
  value: 330,
};

/** A transaction in Esplora's shape: optional beacon output, optional OP_RETURN memo, and a change output. */
function btx(
  txid: string,
  holder: string | null,
  memo: string | null,
  height: number | null,
  opts: { payBeacon?: boolean; before?: EsploraTx["vout"] } = {},
): EsploraTx {
  const vout: EsploraTx["vout"] = [...(opts.before ?? [])];
  if (opts.payBeacon !== false) vout.push(beaconOutput);
  if (memo !== null) vout.push({ scriptpubkey: opReturn(memo), scriptpubkey_type: "op_return", value: 0 });
  vout.push({ scriptpubkey: `0014${"11".repeat(20)}`, scriptpubkey_type: "v0_p2wpkh", scriptpubkey_address: H1, value: 12_000 });
  return {
    txid,
    status:
      height === null
        ? { confirmed: false }
        : { confirmed: true, block_height: height, block_time: timeOf(height), block_hash: "00".repeat(32) },
    vin: [{ prevout: holder === null ? null : { scriptpubkey_address: holder }, is_coinbase: holder === null }],
    vout,
  };
}

// Same block: ordered by txid, so H2 (txid ...10) precedes H1 (txid ...20).
const h1c1 = btx(id(0x20), H1, commitMemo(root(1), 1), 800_000);
const h2c1 = btx(id(0x10), H2, commitMemo(root(2), 1), 800_000);
const h3c1 = btx(id(0x30), H3, commitMemo(root(3), 1), 800_001);
const h1c2 = btx(id(0x40), H1, commitMemo(root(4), 2), 800_002);
const h2Revoke = btx(id(0x50), H2, REVOKE_MEMO, 800_003);
const h3Revoke = btx(id(0x60), H3, REVOKE_MEMO, 800_004);
const h3c2 = btx(id(0x70), H3, commitMemo(root(5), 1), 800_005);
const h4EarlyRevoke = btx(id(0x80), H4, REVOKE_MEMO, 799_999);
// The first OP_RETURN is not a memo; the second one is.
const h4c1 = btx(id(0x90), H4, commitMemo(root(6), 3), 800_006, {
  before: [{ scriptpubkey: opReturn("hello"), scriptpubkey_type: "op_return", value: 0 }],
});

const h4Commit = commitMemo(root(7), 1);
const noise: EsploraTx[] = [
  btx(id(0xa1), H4, h4Commit, null), // unconfirmed
  btx(id(0xa2), H4, h4Commit, 800_007, { payBeacon: false }), // memo without the beacon output
  btx(id(0xa3), H4, null, 800_007), // beacon output without a memo
  btx(id(0xa4), H4, "hello", 800_007), // OP_RETURN that is not a memo
  btx(id(0xa5), null, h4Commit, 800_007), // coinbase: no prevout address
];

// Newest first, as Esplora lists them, with a duplicate.
const apiOrder = [...noise, h4c1, h3c2, h3Revoke, h2Revoke, h1c2, h3c1, h1c1, h2c1, h1c1, h4EarlyRevoke];

describe("aggregateBtcTxs", () => {
  it("numbers passports by first commit and applies updates and revocations", () => {
    const result = aggregateBtcTxs(apiOrder, BTC_REGISTRY_BEACON);
    expect(result.entries.map((e) => [e.number, e.wallet])).toEqual([
      [1, H2],
      [2, H1],
      [3, H3],
      [4, H4],
    ]);
    expect(result.total).toBe(4);
    expect(result.active).toBe(3);

    expect(result.entries[1]).toEqual({
      number: 2,
      wallet: H1,
      root: root(4),
      keySet: 2,
      signature: h1c2.txid,
      slot: 800_002,
      blockTime: timeOf(800_002),
      firstSignature: h1c1.txid,
      firstBlockTime: timeOf(800_000),
      commits: 2,
      revoked: false,
    });

    const [h2, , h3, h4] = result.entries;
    expect(h2).toMatchObject({ revoked: true, commits: 1, root: root(2), signature: h2c1.txid });
    expect(h3).toMatchObject({ revoked: false, commits: 2, root: root(5), signature: h3c2.txid, firstSignature: h3c1.txid });
    expect(h4).toMatchObject({ revoked: false, commits: 1, keySet: 3, root: root(6), slot: 800_006 });

    expect(result.recent.map((r) => r.wallet)).toEqual([H4, H3, H1, H2]);
  });

  it("orders by height, then block time, then txid, regardless of input order", () => {
    expect(aggregateBtcTxs([...apiOrder].reverse(), BTC_REGISTRY_BEACON)).toEqual(aggregateBtcTxs(apiOrder, BTC_REGISTRY_BEACON));
  });

  it("ignores unconfirmed, coinbase and incomplete transactions", () => {
    expect(aggregateBtcTxs([...noise, h4EarlyRevoke], BTC_REGISTRY_BEACON)).toEqual({ total: 0, active: 0, entries: [], recent: [] });
  });

  it("matches the beacon case-insensitively and only the given beacon", () => {
    expect(aggregateBtcTxs(apiOrder, BTC_REGISTRY_BEACON.toUpperCase()).total).toBe(4);
    expect(aggregateBtcTxs(apiOrder, H2).total).toBe(0);
  });
});

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function stubFetch(handler: (url: URL) => Response) {
  const calls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL) => {
      const url = new URL(String(input));
      calls.push(url.toString());
      return handler(url);
    }),
  );
  return calls;
}

describe("getBtcRegistrySnapshot", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  const fillers = Array.from({ length: 16 }, (_, i) => btx(id(0x100 + i), H4, null, 800_010));
  const page1 = [...noise, h4c1, h3c2, h3Revoke, h2Revoke, ...fillers];
  const page2 = [h1c2, h3c1, h1c1, h2c1, h4EarlyRevoke];
  const lastOfPage1 = page1[page1.length - 1].txid;

  it("pages with the last txid and falls back to the next Esplora URL", async () => {
    expect(page1).toHaveLength(25);
    const calls = stubFetch((url) => {
      if (url.pathname.endsWith(`/txs/chain/${lastOfPage1}`)) return jsonResponse(page2);
      if (url.hostname === "esplora-a.test") return jsonResponse("unavailable", 503);
      return jsonResponse(page1);
    });
    const snapshot = await getBtcRegistrySnapshot(OPTS);

    expect(calls).toEqual([
      `https://esplora-a.test/api/address/${BTC_REGISTRY_BEACON}/txs/chain`,
      `https://esplora-b.test/api/address/${BTC_REGISTRY_BEACON}/txs/chain`,
      `https://esplora-a.test/api/address/${BTC_REGISTRY_BEACON}/txs/chain/${lastOfPage1}`,
    ]);
    expect(snapshot).toMatchObject({ chain: "btc", beacon: BTC_REGISTRY_BEACON, total: 4, active: 3, truncated: false });
    expect(Object.keys(snapshot)).toEqual(["chain", "beacon", "total", "active", "entries", "recent", "updatedAt", "truncated"]);
    expect(snapshot.entries.map((e) => e.wallet)).toEqual([H2, H1, H3, H4]);
  });

  it("finds a passport by address (Bech32 in any case, Base58 exactly)", async () => {
    stubFetch((url) => jsonResponse(url.pathname.endsWith(`/txs/chain/${lastOfPage1}`) ? page2 : page1));
    expect((await getBtcPassportWith(H1.toUpperCase()))?.number).toBe(2);
    expect((await getBtcPassportWith(H3))?.number).toBe(3);
    expect(await getBtcPassportWith(H3.toLowerCase())).toBeNull();
    expect(await getBtcPassportWith(BTC_REGISTRY_BEACON)).toBeNull();
  });

  it("stops after 20 full pages and flags the snapshot as truncated", async () => {
    const full = Array.from({ length: 25 }, (_, i) => btx(id(0x200 + i), H4, null, 800_020));
    const calls = stubFetch(() => jsonResponse(full));
    const snapshot = await getBtcRegistrySnapshot(OPTS);
    expect(calls).toHaveLength(20);
    expect(snapshot.truncated).toBe(true);
    expect(snapshot.total).toBe(0);
  });

  it("reports failures when every Esplora URL fails", async () => {
    const calls = stubFetch(() => jsonResponse("unavailable", 503));
    await expect(getBtcRegistrySnapshot(OPTS)).rejects.toThrow("Bitcoin registry unavailable (HTTP 503)");
    expect(calls).toHaveLength(2);
  });
});
