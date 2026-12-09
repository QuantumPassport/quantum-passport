import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { describe, expect, it } from "vitest";
import { toBase58 } from "../encoding.js";
import { commitMemo, parseMemo, REVOKE_MEMO } from "../pq/commitment.js";
import { isEthAddress, publicKeyToAddress, toChecksumAddress } from "./address.js";
import { calldataToMemo, deriveEthBeacon, ETH_REGISTRY_BEACON, memoToCalldata } from "./beacon.js";
import { personalMessageHash, recoverPersonalSigner } from "./eip191.js";

// https://eips.ethereum.org/EIPS/eip-55#test-cases
const EIP55_VECTORS = [
  // All caps
  "0x52908400098527886E0F7030069857D2E4169EE7",
  "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
  // All lower
  "0xde709f2102306220921060314715629080e2fb77",
  "0x27b1fdb04752bbc536007a920d24acb045561c26",
  // Normal
  "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
  "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
  "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
  "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
];

describe("EIP-55 addresses", () => {
  it("reproduces the EIP test vectors from any letter case", () => {
    for (const vector of EIP55_VECTORS) {
      expect(toChecksumAddress(vector.toLowerCase())).toBe(vector);
      expect(toChecksumAddress(`0x${vector.slice(2).toUpperCase()}`)).toBe(vector);
      expect(isEthAddress(vector)).toBe(true);
    }
  });

  it("accepts single-case addresses and rejects bad checksums or shapes", () => {
    const good = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    expect(isEthAddress(good.toLowerCase())).toBe(true);
    expect(isEthAddress(`0x${good.slice(2).toUpperCase()}`)).toBe(true);
    expect(isEthAddress("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD")).toBe(false); // one letter's case flipped
    expect(isEthAddress(good.slice(2))).toBe(false); // no 0x
    expect(isEthAddress(good.slice(0, -1))).toBe(false); // 39 hex chars
    expect(isEthAddress(`${good}0`)).toBe(false); // 41 hex chars
    expect(isEthAddress("0xg000000000000000000000000000000000000000")).toBe(false);
    expect(isEthAddress(42)).toBe(false);
    expect(isEthAddress(null)).toBe(false);
    expect(() => toChecksumAddress("0x1234")).toThrow();
  });
});

describe("EIP-191 personal_sign", () => {
  // Private key and expected results from the web3.js `accounts.sign` documentation.
  const WEB3_KEY = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
  const WEB3_ADDRESS = "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23";
  const WEB3_SIGNATURE =
    "0xb91467e570a6466aa9e9876cbcd013baba02900b8979d43fe208a4a4f339f5fd6007e74cd82e037b800186422fc2da167c747ef045e5d18a5f5d4300f8e1a0291c";

  /** Sign like a wallet: RFC 6979 over the EIP-191 digest, returned as r ‖ s ‖ v. */
  function walletSign(message: string, secretKey: Uint8Array, vOffset: 0 | 27 = 27) {
    const sig = secp256k1.sign(personalMessageHash(message), secretKey, { prehash: false, format: "recovered" });
    return `0x${bytesToHex(concatBytes(sig.subarray(1), Uint8Array.of(sig[0] + vOffset)))}`;
  }

  it("hashes with the EIP-191 prefix (ethers.js and web3.js vectors)", () => {
    expect(bytesToHex(personalMessageHash("Hello World"))).toBe("a1de988600a42c4b4ab089b619297c17d53cffae5d5120d82d8a92d0bb3b78f2");
    expect(bytesToHex(personalMessageHash("Some data"))).toBe("1da44b586eb0729ff70a73c326926f6ed5a25f5b056e7f47fbc6e58d86871655");
  });

  it("uses the UTF-8 byte length, not the string length", () => {
    const message = "Quantum Passport ✓ 🛂";
    const bytes = utf8ToBytes(message);
    expect(bytes.length).not.toBe(message.length);
    const expected = keccak_256(concatBytes(utf8ToBytes(`\x19Ethereum Signed Message:\n${bytes.length}`), bytes));
    expect(bytesToHex(personalMessageHash(message))).toBe(bytesToHex(expected));
  });

  it("recovers the web3.js documentation signature", () => {
    expect(publicKeyToAddress(secp256k1.getPublicKey(hexToBytes(WEB3_KEY), false))).toBe(WEB3_ADDRESS);
    expect(recoverPersonalSigner("Some data", WEB3_SIGNATURE)).toBe(WEB3_ADDRESS);
    // noble's deterministic signature is byte-identical to the one web3.js documents.
    expect(walletSign("Some data", hexToBytes(WEB3_KEY))).toBe(WEB3_SIGNATURE);
  });

  it("recovers the signer of a message signed with a fixed key, for v = 27/28 and 0/1", () => {
    const secretKey = Uint8Array.from({ length: 32 }, (_, i) => 0xa0 + i);
    const address = publicKeyToAddress(secp256k1.getPublicKey(secretKey, false));
    for (const message of ["Quantum Passport\nKey set: 1", "Quantum Passport ✓ 🛂", ""]) {
      const sig27 = walletSign(message, secretKey, 27);
      const sig0 = walletSign(message, secretKey, 0);
      expect(recoverPersonalSigner(message, sig27)).toBe(address);
      expect(recoverPersonalSigner(message, sig0)).toBe(address);
      expect(recoverPersonalSigner(message, sig27.slice(2).toUpperCase())).toBe(address);
      expect(recoverPersonalSigner(`${message}!`, sig27)).not.toBe(address);
    }
  });

  it("rejects malformed signatures", () => {
    const body = WEB3_SIGNATURE.slice(2, -2);
    expect(() => recoverPersonalSigner("Some data", `0x${body}1d`)).toThrow(/recovery byte/); // v = 29
    expect(() => recoverPersonalSigner("Some data", `0x${body}02`)).toThrow(/recovery byte/); // v = 2
    expect(() => recoverPersonalSigner("Some data", `0x${body}`)).toThrow(); // 64 bytes
    expect(() => recoverPersonalSigner("Some data", `0x${body}1c00`)).toThrow(); // 66 bytes
    expect(() => recoverPersonalSigner("Some data", `0x${"zz".repeat(65)}`)).toThrow();
    expect(() => recoverPersonalSigner("Some data", `0x${"00".repeat(64)}1b`)).toThrow(); // r = s = 0
  });
});

describe("Ethereum registry beacon", () => {
  it("is the checksummed last 20 bytes of keccak256(tag)", () => {
    expect(ETH_REGISTRY_BEACON).toBe(deriveEthBeacon());
    expect(isEthAddress(ETH_REGISTRY_BEACON)).toBe(true);
    expect(toChecksumAddress(ETH_REGISTRY_BEACON)).toBe(ETH_REGISTRY_BEACON);
    const digest = keccak_256(utf8ToBytes("quantum-passport/registry/v1"));
    expect(ETH_REGISTRY_BEACON.toLowerCase()).toBe(`0x${bytesToHex(digest.subarray(12))}`);
  });

  const root = toBase58(new Uint8Array(32).fill(7));

  it("round-trips memos through calldata", () => {
    for (const memo of [commitMemo(root, 1), commitMemo(root, 12), REVOKE_MEMO]) {
      const data = memoToCalldata(memo);
      expect(data).toMatch(/^0x[0-9a-f]+$/);
      expect(data).toBe(`0x${bytesToHex(utf8ToBytes(memo))}`);
      expect(calldataToMemo(data)).toBe(memo);
      expect(calldataToMemo(data.slice(2).toUpperCase())).toBe(memo);
    }
    expect(memoToCalldata(REVOKE_MEMO)).toBe("0x5150415353317c7265766f6b65");
  });

  it("decodes tolerantly but returns null for anything that is not a passport memo", () => {
    const memo = commitMemo(root, 1);
    // Invalid UTF-8 before the memo and NUL padding after it.
    const noisy = calldataToMemo(`0xfffe${memoToCalldata(memo).slice(2)}0000`);
    expect(noisy).not.toBeNull();
    expect(parseMemo(noisy)).toEqual(parseMemo(memo));

    expect(calldataToMemo("0x")).toBeNull();
    expect(calldataToMemo("")).toBeNull();
    expect(calldataToMemo(memoToCalldata("hello"))).toBeNull();
    expect(calldataToMemo(memoToCalldata("QPASS1|bogus"))).toBeNull();
    expect(calldataToMemo(memoToCalldata(`QPASS1|commit|ks0|${root}`))).toBeNull();
    expect(calldataToMemo(`0x${memoToCalldata(memo).slice(3)}`)).toBeNull(); // odd length
    expect(calldataToMemo("0xzz")).toBeNull();
    // ERC-20 transfer calldata
    expect(calldataToMemo(`0xa9059cbb${"00".repeat(12)}${ETH_REGISTRY_BEACON.slice(2)}${"00".repeat(31)}01`)).toBeNull();
  });
});
