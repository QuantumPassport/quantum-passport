import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

const HEX_ADDRESS = /^0x[0-9a-fA-F]{40}$/;

/**
 * EIP-55 mixed-case checksum form of an address. Input may be in any letter case.
 * Throws if `addr` is not "0x" followed by 40 hex characters.
 */
export function toChecksumAddress(addr: string): string {
  if (!HEX_ADDRESS.test(addr)) throw new Error("Not a 20-byte hex address");
  const lower = addr.slice(2).toLowerCase();
  const hash = bytesToHex(keccak_256(utf8ToBytes(lower)));
  let out = "0x";
  for (let i = 0; i < 40; i++) out += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  return out;
}

/**
 * True for "0x" followed by 40 hex characters. All-lowercase and all-uppercase addresses carry no checksum
 * and are accepted as they are; mixed-case addresses must match their EIP-55 checksum, which catches typos.
 * Does not trim: callers trim user input first.
 */
export function isEthAddress(value: unknown): value is `0x${string}` {
  if (typeof value !== "string" || !HEX_ADDRESS.test(value)) return false;
  const body = value.slice(2);
  if (body === body.toLowerCase() || body === body.toUpperCase()) return true;
  return toChecksumAddress(value) === value;
}

/** Checksummed address of an uncompressed secp256k1 public key (65 bytes with the 0x04 prefix, or the 64-byte body). */
export function publicKeyToAddress(publicKey: Uint8Array): string {
  const body = publicKey.length === 65 && publicKey[0] === 0x04 ? publicKey.subarray(1) : publicKey;
  if (body.length !== 64) throw new Error("Expected an uncompressed secp256k1 public key");
  return toChecksumAddress(`0x${bytesToHex(keccak_256(body).subarray(12))}`);
}
