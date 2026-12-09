import { schnorr, secp256k1 } from "@noble/curves/secp256k1.js";
import { ripemd160 } from "@noble/hashes/legacy.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import bs58 from "bs58";
import { encodeSegwitAddress } from "./bech32.js";

const MAGIC = utf8ToBytes("Bitcoin Signed Message:\n");
const N = secp256k1.Point.CURVE().n;

function varint(n: number): Uint8Array {
  if (n < 0xfd) return new Uint8Array([n]);
  if (n <= 0xffff) return new Uint8Array([0xfd, n & 0xff, n >> 8]);
  return new Uint8Array([0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff]);
}

/** Double-SHA256 of the "Bitcoin Signed Message" envelope (BIP-137 / Electrum). */
export function bitcoinMessageHash(message: string): Uint8Array {
  const body = utf8ToBytes(message);
  return sha256(sha256(concatBytes(varint(MAGIC.length), MAGIC, varint(body.length), body)));
}

export function hash160(data: Uint8Array) {
  return ripemd160(sha256(data));
}

function base58check(version: number, payload: Uint8Array) {
  const body = concatBytes(new Uint8Array([version]), payload);
  return bs58.encode(concatBytes(body, sha256(sha256(body)).subarray(0, 4)));
}

function bytesToBigInt(bytes: Uint8Array) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

/** BIP-86 key-path output key for an internal public key (x-only, 32 bytes). */
export function taprootOutputKey(internal: Uint8Array): Uint8Array {
  const x = internal.length === 33 ? internal.subarray(1) : internal;
  const P = schnorr.utils.lift_x(bytesToBigInt(x));
  const t = bytesToBigInt(schnorr.utils.taggedHash("TapTweak", x)) % N;
  return P.add(secp256k1.Point.BASE.multiply(t)).toBytes(true).subarray(1);
}

/** Every mainnet address a single public key can control, by type. */
export function addressesForPublicKey(publicKey: Uint8Array): { p2pkh: string[]; p2sh: string; p2wpkh: string; p2tr: string[] } {
  const point = secp256k1.Point.fromBytes(publicKey);
  const compressed = point.toBytes(true);
  const uncompressed = point.toBytes(false);
  const h = hash160(compressed);
  return {
    p2pkh: [base58check(0x00, h), base58check(0x00, hash160(uncompressed))],
    p2sh: base58check(0x05, hash160(concatBytes(new Uint8Array([0x00, 0x14]), h))),
    p2wpkh: encodeSegwitAddress("bc", 0, h),
    p2tr: [encodeSegwitAddress("bc", 1, taprootOutputKey(compressed)), encodeSegwitAddress("bc", 1, compressed.subarray(1))],
  };
}

/**
 * Verify a 65-byte compact "Bitcoin Signed Message" signature (header + r + s) against an address.
 * Returns null when the format can't be checked this way (e.g. BIP-322 witness signatures).
 */
export function verifyBitcoinMessage(message: string, signature: Uint8Array, address: string): boolean | null {
  if (signature.length !== 65) return null;
  const header = signature[0];
  if (header < 27 || header > 42) return null;
  const recovery = (header - 27) & 3;
  let publicKey: Uint8Array;
  try {
    publicKey = secp256k1.recoverPublicKey(concatBytes(new Uint8Array([recovery]), signature.subarray(1)), bitcoinMessageHash(message), { prehash: false });
  } catch {
    return false;
  }
  const target = /^bc1/i.test(address) ? address.toLowerCase() : address;
  const all = addressesForPublicKey(publicKey);
  return [...all.p2pkh, all.p2sh, all.p2wpkh, ...all.p2tr].includes(target);
}

/** Sign like a wallet does: compact signature with a BIP-137 header for the given address type. */
export function signBitcoinMessage(message: string, secretKey: Uint8Array, type: "p2wpkh" | "p2pkh" = "p2wpkh"): Uint8Array {
  const recovered = secp256k1.sign(bitcoinMessageHash(message), secretKey, { prehash: false, format: "recovered" });
  const out = new Uint8Array(65);
  out[0] = (type === "p2wpkh" ? 39 : 31) + recovered[0];
  out.set(recovered.subarray(1), 1);
  return out;
}
