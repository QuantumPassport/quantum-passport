import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { describe, expect, it } from "vitest";
import { toBase58 } from "../encoding.js";
import { commitMemo, parseMemo, REVOKE_MEMO } from "../pq/commitment.js";
import { decodeSegwit, detectBitcoinAddress } from "./address.js";
import { encodeSegwitAddress } from "./bech32.js";
import { BTC_REGISTRY_BEACON, btcBeaconWitnessScript, deriveBtcBeacon, opReturnMemo } from "./beacon.js";

/**
 * BIP-350 "valid segwit addresses" with their scriptPubKeys. The list includes BIP-173's version 0 vectors;
 * BIP-173's v1+ vectors used Bech32 and were replaced by these Bech32m ones.
 */
const VALID_SEGWIT: [address: string, scriptPubKey: string][] = [
  ["BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"],
  ["tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"],
  [
    "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
    "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
  ],
  ["BC1SW50QGDZ25J", "6002751e"],
  ["bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "5210751e76e8199196d454941c45d1b3a323"],
  ["tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy", "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"],
  ["tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c", "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"],
  ["bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"],
];

/** OP_0 / OP_1..OP_16, then a push of the witness program. */
function witnessFromScript(scriptHex: string) {
  const script = hexToBytes(scriptHex);
  expect(script[1]).toBe(script.length - 2);
  return { version: script[0] === 0 ? 0 : script[0] - 0x50, program: script.subarray(2) };
}

describe("segwit address encoder", () => {
  it("reproduces the BIP-173 / BIP-350 test vectors", () => {
    for (const [address, script] of VALID_SEGWIT) {
      const { version, program } = witnessFromScript(script);
      const hrp = address.slice(0, address.lastIndexOf("1"));
      expect(encodeSegwitAddress(hrp, version, program)).toBe(address.toLowerCase());
    }
  });

  it("round-trips the mainnet vectors through decodeSegwit", () => {
    const mainnet = VALID_SEGWIT.filter(([address]) => /^bc1/i.test(address));
    expect(mainnet.length).toBe(5);
    for (const [address, script] of mainnet) {
      const { version, program } = witnessFromScript(script);
      const decoded = decodeSegwit(encodeSegwitAddress("bc", version, program));
      expect(decoded).not.toBeNull();
      expect(decoded!.version).toBe(version);
      expect(bytesToHex(decoded!.program)).toBe(bytesToHex(program));
      expect(bytesToHex(decodeSegwit(address)!.program)).toBe(bytesToHex(program));
    }
  });

  it("round-trips every witness version and program length", () => {
    for (let version = 0; version <= 16; version++) {
      for (const length of version === 0 ? [20, 32] : [2, 20, 31, 32, 40]) {
        const program = Uint8Array.from({ length }, (_, i) => (i * 37 + version * 11 + 5) & 0xff);
        const decoded = decodeSegwit(encodeSegwitAddress("bc", version, program));
        expect(decoded?.version).toBe(version);
        expect(bytesToHex(decoded!.program)).toBe(bytesToHex(program));
      }
    }
  });

  it("uses Bech32m for version 1+, so BIP-173's original Bech32 v1 vector is not produced", () => {
    const bip173Bech32 = "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx";
    const { version, program } = witnessFromScript(VALID_SEGWIT[2][1]);
    expect(encodeSegwitAddress("bc", version, program)).not.toBe(bip173Bech32);
    expect(decodeSegwit(bip173Bech32)).toBeNull();
  });

  it("rejects invalid versions, program lengths and HRPs", () => {
    expect(() => encodeSegwitAddress("bc", 17, new Uint8Array(32))).toThrow();
    expect(() => encodeSegwitAddress("bc", -1, new Uint8Array(32))).toThrow();
    expect(() => encodeSegwitAddress("bc", 1.5, new Uint8Array(32))).toThrow();
    expect(() => encodeSegwitAddress("bc", 1, new Uint8Array(1))).toThrow();
    expect(() => encodeSegwitAddress("bc", 1, new Uint8Array(41))).toThrow();
    expect(() => encodeSegwitAddress("bc", 0, new Uint8Array(21))).toThrow();
    expect(() => encodeSegwitAddress("", 0, new Uint8Array(20))).toThrow();
    expect(() => encodeSegwitAddress("b c", 0, new Uint8Array(20))).toThrow();
    expect(() => encodeSegwitAddress("x".repeat(30), 1, new Uint8Array(40))).toThrow(/90/);
  });
});

describe("Bitcoin registry beacon", () => {
  it("is the mainnet P2WSH of OP_RETURN <tag>, which can never be spent", () => {
    const tag = utf8ToBytes("quantum-passport/registry/v1");
    const script = btcBeaconWitnessScript();
    expect(bytesToHex(script)).toBe(bytesToHex(concatBytes(Uint8Array.of(0x6a, tag.length), tag)));
    expect(script[0]).toBe(0x6a);

    expect(BTC_REGISTRY_BEACON).toBe(deriveBtcBeacon());
    expect(detectBitcoinAddress(BTC_REGISTRY_BEACON)).toBe("p2wsh");
    const decoded = decodeSegwit(BTC_REGISTRY_BEACON)!;
    expect(decoded.version).toBe(0);
    expect(bytesToHex(decoded.program)).toBe(bytesToHex(sha256(script)));
  });
});

describe("opReturnMemo", () => {
  const memo = commitMemo(toBase58(new Uint8Array(32).fill(9)), 1);
  const payload = utf8ToBytes(memo);
  const script = (...parts: (number[] | Uint8Array)[]) => bytesToHex(concatBytes(...parts.map((p) => Uint8Array.from(p))));

  it("reads direct pushes, OP_PUSHDATA1 and OP_PUSHDATA2", () => {
    expect(payload.length).toBeLessThanOrEqual(0x4b);
    expect(opReturnMemo(script([0x6a, payload.length], payload))).toBe(memo);
    expect(opReturnMemo(script([0x6a, 0x4c, payload.length], payload))).toBe(memo);
    expect(opReturnMemo(script([0x6a, 0x4d, payload.length, 0x00], payload))).toBe(memo);

    const revoke = utf8ToBytes(REVOKE_MEMO);
    expect(opReturnMemo(script([0x6a, revoke.length], revoke))).toBe(REVOKE_MEMO);

    // A 300+ byte payload needs OP_PUSHDATA2's little-endian length.
    const long = utf8ToBytes(`${memo}${" ".repeat(260)}`);
    expect(long.length).toBeGreaterThan(0xff);
    const hex = script([0x6a, 0x4d, long.length & 0xff, long.length >> 8], long);
    expect(opReturnMemo(hex)).toBe(memo);
    expect(opReturnMemo(hex.toUpperCase())).toBe(memo);
  });

  it("joins consecutive pushes", () => {
    const head = utf8ToBytes("QPASS1|");
    const tail = utf8ToBytes(memo.slice("QPASS1|".length));
    expect(opReturnMemo(script([0x6a, head.length], head, [tail.length], tail))).toBe(memo);
    expect(opReturnMemo(script([0x6a, 0x00, payload.length], payload))).toBe(memo); // OP_0 pushes nothing
  });

  it("returns null for other outputs and malformed scripts", () => {
    const hello = utf8ToBytes("hello world");
    expect(opReturnMemo(script([0x6a, hello.length], hello))).toBeNull();
    expect(opReturnMemo(script([0x00, 0x14], new Uint8Array(20)))).toBeNull(); // P2WPKH
    expect(opReturnMemo(script([0x00, payload.length], payload))).toBeNull(); // not OP_RETURN
    expect(opReturnMemo(script([0x6a, payload.length + 1], payload))).toBeNull(); // push runs past the end
    expect(opReturnMemo(script([0x6a, 0x4c]))).toBeNull(); // truncated OP_PUSHDATA1
    expect(opReturnMemo(script([0x6a, 0x4d, 0x01]))).toBeNull(); // truncated OP_PUSHDATA2
    expect(opReturnMemo(script([0x6a, 0x5d, payload.length], payload))).toBeNull(); // Runes-style OP_13
    expect(opReturnMemo(script([0x6a, 0x4e, payload.length, 0, 0, 0], payload))).toBeNull(); // OP_PUSHDATA4 unsupported
    expect(opReturnMemo("6a")).toBeNull();
    expect(opReturnMemo("")).toBeNull();
    expect(opReturnMemo("6a0")).toBeNull();
    expect(opReturnMemo("6azz")).toBeNull();
    // Coinbase witness commitment, as returned by Esplora.
    expect(opReturnMemo("6a24aa21a9ed3f3e5e5e99c11cfe81cbeff89de7091d13128ccbec709ed11468fe558b46ed0d")).toBeNull();
  });

  it("returns text that parseMemo accepts", () => {
    const parsed = parseMemo(opReturnMemo(script([0x6a, payload.length], payload)));
    expect(parsed).toEqual({ kind: "commit", keySet: 1, root: toBase58(new Uint8Array(32).fill(9)) });
  });
});
