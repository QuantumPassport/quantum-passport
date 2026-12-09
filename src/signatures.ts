import { ed25519 } from "@noble/curves/ed25519.js";
import { verifyBitcoinMessage } from "./bitcoin/message.js";
import type { ChainId } from "./chains.js";
import { bytesEqual, fromBase58, fromBase64, fromHex, toHex, utf8 } from "./encoding.js";
import { toChecksumAddress } from "./ethereum/address.js";
import { recoverPersonalSigner } from "./ethereum/eip191.js";
import { normalizeEcdsaRS } from "./pq/derive.js";

/** The wallet returned something the key derivation can't use (smart-contract wallets, BIP-322 witnesses, …). */
export class UnsupportedSignatureError extends Error {}

/**
 * Turn the raw bytes a wallet returned into the 64-byte input the key derivation uses.
 * - Solana: the 64-byte Ed25519 signature, as is.
 * - Ethereum: `personal_sign` returns r || s || v (65 bytes); the input is r || s with s normalized to the low half.
 * - Bitcoin: a compact "Bitcoin Signed Message" is header || r || s (65 bytes); the input is r || s, low-s normalized.
 */
export function derivationInput(chain: ChainId, raw: Uint8Array): Uint8Array {
  if (chain === "sol") {
    if (raw.length !== 64) throw new UnsupportedSignatureError("Expected a 64-byte Ed25519 signature.");
    return raw;
  }
  if (raw.length !== 65) throw new UnsupportedSignatureError("This wallet's signatures can't recreate keys (common with smart-contract and multisig wallets).");
  return normalizeEcdsaRS(chain === "eth" ? raw.subarray(0, 64) : raw.subarray(1, 65));
}

/**
 * Check that a wallet's signature over `message` was made by `address`.
 * Returns null when the signature format can't be checked this way (Bitcoin BIP-322 witness signatures).
 */
export function verifyDerivationSignature(chain: ChainId, message: string, raw: Uint8Array, address: string): boolean | null {
  try {
    if (chain === "sol") return raw.length === 64 && ed25519.verify(raw, utf8(message), fromBase58(address));
    if (chain === "eth") return raw.length === 65 && recoverPersonalSigner(message, `0x${toHex(raw)}`) === toChecksumAddress(address);
    return verifyBitcoinMessage(message, raw, address);
  } catch {
    return false;
  }
}

/**
 * The app asks the wallet to sign the derivation message twice and continues only if both signatures are identical:
 * a wallet that doesn't sign deterministically could never recreate the same keys later.
 */
export function signaturesMatch(a: Uint8Array, b: Uint8Array) {
  return bytesEqual(a, b);
}

/**
 * Decode a signature as wallets and explorers usually print it: hex (with or without 0x), base64 (Bitcoin wallets),
 * or base58 (Solana wallets).
 */
export function decodeSignatureText(chain: ChainId, text: string): Uint8Array {
  const value = text.trim();
  if (/^(0x)?[0-9a-fA-F]+$/.test(value) && value.replace(/^0x/, "").length % 2 === 0) return fromHex(value);
  if (chain === "sol" && /^[1-9A-HJ-NP-Za-km-z]+$/.test(value)) return fromBase58(value);
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return fromBase64(value);
  throw new Error("Couldn't read the signature: use hex, base64 or (Solana) base58.");
}
