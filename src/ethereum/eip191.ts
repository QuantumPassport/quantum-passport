import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { publicKeyToAddress } from "./address.js";

/**
 * Digest that `personal_sign` signs (EIP-191 version 0x45):
 * keccak256("\x19Ethereum Signed Message:\n" + byte length of the UTF-8 message + message).
 */
export function personalMessageHash(message: string): Uint8Array {
  const body = utf8ToBytes(message);
  return keccak_256(concatBytes(utf8ToBytes(`\x19Ethereum Signed Message:\n${body.length}`), body));
}

/**
 * Checksummed address that produced a `personal_sign` signature over `message`.
 * `signature` is 65 bytes of hex (r ‖ s ‖ v, "0x" optional) with v = 27/28 or 0/1.
 * Throws on malformed signatures. Any well-formed signature recovers *some* address,
 * so callers must compare the result with the address they expect.
 */
export function recoverPersonalSigner(message: string, signature: string): string {
  const hex = signature.trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{130}$/.test(hex)) throw new Error("Expected a 65-byte hex signature");
  const bytes = hexToBytes(hex);
  const v = bytes[64];
  const recovery = v === 27 || v === 28 ? v - 27 : v === 0 || v === 1 ? v : null;
  if (recovery === null) throw new Error(`Unsupported signature recovery byte (v = ${v})`);
  // noble's "recovered" format puts the recovery id first: recovery ‖ r ‖ s.
  const sig = secp256k1.Signature.fromBytes(concatBytes(Uint8Array.of(recovery), bytes.subarray(0, 64)), "recovered");
  return publicKeyToAddress(sig.recoverPublicKey(personalMessageHash(message)).toBytes(false));
}
