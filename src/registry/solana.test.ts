import { afterEach, describe, expect, it, vi } from "vitest";
import { toBase58 } from "../encoding.js";
import { commitMemo, REVOKE_MEMO } from "../pq/commitment.js";
import { PROGRAM_IDS, REGISTRY_BEACON } from "../solana/constants.js";
import { getSolanaPassport, getSolanaRegistrySnapshot, verifySolanaCommitTx } from "./solana.js";

const RPC = "https://solana-rpc.test";
const W1 = "9C6hybhQ6Aycep9jaUnP6uL9ZYvDjUp1aSkFWPUFJtpj";
const W2 = toBase58(new Uint8Array(32).fill(0xee));
const root = (n: number) => toBase58(new Uint8Array(32).fill(n));

type Opts = { signer?: boolean; beaconWritable?: boolean; noBeacon?: boolean; err?: unknown; memoProgram?: string };

/** A confirmed transaction in the RPC's jsonParsed shape. */
function parsedTx(feePayer: string, memo: string, slot: number, opts: Opts = {}) {
  return {
    slot,
    blockTime: 1_796_000_000 + slot,
    meta: { err: opts.err ?? null },
    transaction: {
      message: {
        accountKeys: [
          { pubkey: feePayer, signer: opts.signer ?? true, writable: true },
          ...(opts.noBeacon ? [] : [{ pubkey: REGISTRY_BEACON, signer: false, writable: opts.beaconWritable ?? false }]),
          { pubkey: PROGRAM_IDS.memo, signer: false, writable: false },
        ],
        instructions: [{ programId: opts.memoProgram ?? PROGRAM_IDS.memo, parsed: memo, program: "spl-memo" }],
      },
    },
  };
}

describe("verifySolanaCommitTx", () => {
  it("accepts a signed memo that references the beacon read-only; the fee payer holds the passport", () => {
    const event = verifySolanaCommitTx(parsedTx(W1, commitMemo(root(1), 1), 10), "sig1");
    expect(event).toEqual({ holder: W1, memo: { kind: "commit", keySet: 1, root: root(1) }, signature: "sig1", slot: 10, blockTime: 1_796_000_010 });
  });

  it("rejects failed transactions, unsigned fee payers, a missing or writable beacon, and memos from other programs", () => {
    const memo = commitMemo(root(1), 1);
    expect(verifySolanaCommitTx(parsedTx(W1, memo, 10, { err: { InstructionError: [0, "x"] } }), "s")).toBeNull();
    expect(verifySolanaCommitTx(parsedTx(W1, memo, 10, { signer: false }), "s")).toBeNull();
    expect(verifySolanaCommitTx(parsedTx(W1, memo, 10, { noBeacon: true }), "s")).toBeNull();
    expect(verifySolanaCommitTx(parsedTx(W1, memo, 10, { beaconWritable: true }), "s")).toBeNull();
    expect(verifySolanaCommitTx(parsedTx(W1, memo, 10, { memoProgram: PROGRAM_IDS.noop }), "s")).toBeNull();
    expect(verifySolanaCommitTx(parsedTx(W1, "hello", 10), "s")).toBeNull();
  });
});

describe("getSolanaRegistrySnapshot", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  // Newest first, as getSignaturesForAddress returns them.
  const signatures = [
    { signature: "s5", slot: 50, err: null, memo: `[37] ${REVOKE_MEMO}`, blockTime: 1 },
    { signature: "s4", slot: 40, err: null, memo: `[52] ${commitMemo(root(3), 2)}`, blockTime: 1 },
    { signature: "s3", slot: 30, err: { InstructionError: [0, "x"] }, memo: commitMemo(root(9), 1), blockTime: 1 },
    { signature: "s2", slot: 20, err: null, memo: commitMemo(root(2), 1), blockTime: 1 },
    { signature: "s1", slot: 10, err: null, memo: commitMemo(root(1), 1), blockTime: 1 },
    { signature: "s0", slot: 5, err: null, memo: "unrelated", blockTime: 1 },
  ];
  const txs: Record<string, unknown> = {
    s1: parsedTx(W1, commitMemo(root(1), 1), 10),
    s2: parsedTx(W2, commitMemo(root(2), 1), 20),
    s4: parsedTx(W1, commitMemo(root(3), 2), 40),
    s5: parsedTx(W2, REVOKE_MEMO, 50),
  };

  function stubRpc() {
    const methods: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: { body: string }) => {
        expect(url).toBe(RPC);
        const { method, params } = JSON.parse(init.body);
        methods.push(method);
        const result = method === "getSignaturesForAddress" ? signatures : (txs[params[0]] ?? null);
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 });
      }),
    );
    return methods;
  }

  it("numbers passports in chain order and applies rotations and revocations", async () => {
    const methods = stubRpc();
    const snapshot = await getSolanaRegistrySnapshot({ rpcUrl: RPC });
    expect(methods.filter((m) => m === "getTransaction")).toHaveLength(4);
    expect(snapshot).toMatchObject({ chain: "sol", beacon: REGISTRY_BEACON, total: 2, active: 1, truncated: false });
    expect(snapshot.entries).toEqual([
      expect.objectContaining({ number: 1, wallet: W1, root: root(3), keySet: 2, commits: 2, firstSignature: "s1", signature: "s4", revoked: false }),
      expect.objectContaining({ number: 2, wallet: W2, root: root(2), keySet: 1, commits: 1, revoked: true }),
    ]);
    expect((await getSolanaPassport(W2, { rpcUrl: RPC }))?.number).toBe(2);
    expect(await getSolanaPassport(REGISTRY_BEACON, { rpcUrl: RPC })).toBeNull();
  });
});
