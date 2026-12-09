import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { parseMemo } from "../pq/commitment.js";
import { toChecksumAddress } from "./address.js";

const BEACON_TAG = "quantum-passport/registry/v1";

/** Last 20 bytes of keccak256("quantum-passport/registry/v1"), checksummed. */
export function deriveEthBeacon(): string {
  return toChecksumAddress(`0x${bytesToHex(keccak_256(utf8ToBytes(BEACON_TAG)).subarray(12))}`);
}

/**
 * Public address every Ethereum commitment is sent to (a 0-ETH transaction whose calldata is the memo),
 * so the registry can be listed from one address history. It is a hash of a public string, not of a
 * public key, so nobody holds its private key: controlling it would take a public key whose keccak-256
 * ends in these 20 bytes, a 2^160 search. Equal to `deriveEthBeacon()` (verified in tests).
 */
export const ETH_REGISTRY_BEACON = "0x1d76Cf70Fd0DF3FE763ba2ba527e13f7b0DaAB37";

/** Transaction calldata for a passport memo: its UTF-8 bytes as 0x-prefixed lowercase hex. */
export function memoToCalldata(memo: string): `0x${string}` {
  return `0x${bytesToHex(utf8ToBytes(memo))}`;
}

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

/**
 * Memo carried by transaction calldata, or null when it is not a passport memo.
 * Hex may be any case, with or without "0x". Invalid UTF-8 is replaced rather than rejected, and
 * surrounding whitespace and NUL padding are trimmed; the text is returned only if `parseMemo` accepts it.
 */
export function calldataToMemo(hex: string): string | null {
  const body = hex.trim().replace(/^0x/i, "");
  if (!body || body.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(body)) return null;
  const text = utf8Decoder.decode(hexToBytes(body)).replace(/^[\s\u0000]+|[\s\u0000]+$/g, "");
  return parseMemo(text) ? text : null;
}
