import { secp256k1 } from "@noble/curves/secp256k1.js";
import { describe, expect, it } from "vitest";
import { addressesForPublicKey, signBitcoinMessage, taprootOutputKey, verifyBitcoinMessage } from "./message.js";

const hex = (h: string) => Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)));

describe("addressesForPublicKey (BIP-44/49/84/86 test vectors, 'abandon … about')", () => {
  it("derives legacy, nested SegWit and native SegWit addresses", () => {
    expect(addressesForPublicKey(hex("03aaeb52dd7494c361049de67cc680e83ebcbbbdbeb13637d92cd845f70308af5e")).p2pkh[0]).toBe("1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA");
    expect(addressesForPublicKey(hex("039b3b694b8fc5b5e07fb069c783cac754f5d38c3e08bed1960e31fdb1dda35c24")).p2sh).toBe("37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf");
    expect(addressesForPublicKey(hex("0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c")).p2wpkh).toBe("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
  });

  it("tweaks a Taproot internal key per BIP-86", () => {
    const out = taprootOutputKey(hex("cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115"));
    expect(Array.from(out, (b) => b.toString(16).padStart(2, "0")).join("")).toBe("a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c");
  });
});

describe("verifyBitcoinMessage", () => {
  const sk = new Uint8Array(32).fill(9);
  const addresses = addressesForPublicKey(secp256k1.getPublicKey(sk));

  it("accepts the signer's SegWit, Taproot and legacy addresses", () => {
    const sig = signBitcoinMessage("Quantum Passport", sk);
    expect(verifyBitcoinMessage("Quantum Passport", sig, addresses.p2wpkh)).toBe(true);
    expect(verifyBitcoinMessage("Quantum Passport", sig, addresses.p2tr[0])).toBe(true);
    expect(verifyBitcoinMessage("Quantum Passport", sig, addresses.p2pkh[0])).toBe(true);
  });

  it("rejects a different message or address, and skips unknown formats", () => {
    const sig = signBitcoinMessage("Quantum Passport", sk);
    expect(verifyBitcoinMessage("Quantum passport", sig, addresses.p2wpkh)).toBe(false);
    expect(verifyBitcoinMessage("Quantum Passport", sig, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")).toBe(false);
    expect(verifyBitcoinMessage("Quantum Passport", new Uint8Array(70), addresses.p2wpkh)).toBeNull();
  });

  it("signs deterministically (RFC 6979)", () => {
    expect(signBitcoinMessage("x", sk)).toEqual(signBitcoinMessage("x", sk));
  });
});
