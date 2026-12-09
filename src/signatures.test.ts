import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";
import { signBitcoinMessage } from "./bitcoin/message.js";
import { toBase58, toBase64, toHex } from "./encoding.js";
import { derivationMessageFor } from "./pq/derive.js";
import { decodeSignatureText, derivationInput, signaturesMatch, UnsupportedSignatureError, verifyDerivationSignature } from "./signatures.js";

const secret = Uint8Array.from({ length: 32 }, (_, i) => i + 1);

describe("wallet signatures", () => {
  it("Solana: verifies an Ed25519 signature over the derivation message and uses it as is", () => {
    const wallet = toBase58(ed25519.getPublicKey(secret));
    const message = derivationMessageFor("sol", wallet, 1);
    const sig = ed25519.sign(new TextEncoder().encode(message), secret);
    expect(verifyDerivationSignature("sol", message, sig, wallet)).toBe(true);
    expect(verifyDerivationSignature("sol", derivationMessageFor("sol", wallet, 2), sig, wallet)).toBe(false);
    expect(derivationInput("sol", sig)).toEqual(sig);
    expect(() => derivationInput("sol", sig.subarray(0, 63))).toThrow(UnsupportedSignatureError);
  });

  it("Ethereum and Bitcoin need a 65-byte recoverable signature", () => {
    expect(() => derivationInput("eth", new Uint8Array(64))).toThrow(UnsupportedSignatureError);
    expect(() => derivationInput("btc", new Uint8Array(71))).toThrow(UnsupportedSignatureError);
  });

  it("Bitcoin: drops the header byte, and a wrong address fails verification", () => {
    const message = derivationMessageFor("btc", "bc1qtest", 1);
    const sig = signBitcoinMessage(message, secret, "p2wpkh");
    expect(toHex(derivationInput("btc", sig))).toBe(toHex(sig.subarray(1)));
    expect(verifyDerivationSignature("btc", message, sig, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")).toBe(false);
  });

  it("decodes hex, 0x-hex, base64 and base58 signatures", () => {
    const sig = Uint8Array.from({ length: 64 }, (_, i) => 255 - i);
    expect(decodeSignatureText("eth", `0x${toHex(sig)}`)).toEqual(sig);
    expect(decodeSignatureText("sol", toHex(sig))).toEqual(sig);
    expect(decodeSignatureText("sol", toBase58(sig))).toEqual(sig);
    expect(decodeSignatureText("btc", toBase64(sig))).toEqual(sig);
    expect(() => decodeSignatureText("eth", "not a signature!")).toThrow();
  });

  it("the determinism check compares every byte", () => {
    const a = new Uint8Array(64).fill(7);
    const b = a.slice();
    expect(signaturesMatch(a, b)).toBe(true);
    b[63] ^= 1;
    expect(signaturesMatch(a, b)).toBe(false);
  });
});
