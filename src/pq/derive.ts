import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { scryptAsync } from "@noble/hashes/scrypt.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import type { ChainId } from "../chains.js";
import type { SchemeKey } from "./schemes.js";

export const DERIVATION_VERSION = 1;

/**
 * The exact text a wallet signs to derive passport keys.
 *
 * WARNING: changing a single byte of this message changes every user's keys.
 * It is versioned; ship a new version instead of editing it.
 * Kept to printable ASCII so hardware wallets can display it.
 */
export function derivationMessage(wallet: string, keySet = 1): string {
  return [
    "Quantum Passport - post-quantum key derivation",
    "",
    "Sign this only on the official Quantum Passport app.",
    "Your signature is used to create your post-quantum backup keys.",
    "Any site that gets this signature could recreate those keys.",
    "",
    "This is not a transaction. It is free and moves no funds.",
    "",
    `Wallet: ${wallet}`,
    `Key set: ${keySet}`,
    `Version: ${DERIVATION_VERSION}`,
  ].join("\n");
}

/**
 * Derivation message for Ethereum and Bitcoin wallets.
 *
 * On these chains the signature alone is not a post-quantum secret (see `deriveMasterFromEcdsaSignature`),
 * so the message says that a passphrase is part of the derivation.
 * Same warning as `derivationMessage`: never edit, version instead.
 */
export function derivationMessageFor(chain: ChainId, wallet: string, keySet = 1): string {
  if (chain === "sol") return derivationMessage(wallet, keySet);
  return [
    "Quantum Passport - post-quantum key derivation",
    "",
    "Sign this only on the official Quantum Passport app.",
    "This signature and your passphrase together create",
    "your post-quantum backup keys.",
    "",
    "This is not a transaction. It is free and moves no funds.",
    "",
    `Chain: ${chain === "eth" ? "Ethereum" : "Bitcoin"}`,
    `Wallet: ${wallet}`,
    `Key set: ${keySet}`,
    `Version: ${DERIVATION_VERSION}`,
  ].join("\n");
}

export type MasterSource = "wallet-signature" | "random";

/** Minimum passphrase length on chains where the wallet signature is not a post-quantum secret. */
export const ECDSA_PASSPHRASE_MIN = 12;

/** Minimum passphrase length for Solana's optional hardened mode (the UI and the library enforce the same value). */
export const HARDENED_PASSPHRASE_MIN = 8;

const MASTER_SALT = utf8ToBytes("quantum-passport/v1/master-salt");

/**
 * Stretch an optional passphrase so it can be mixed into derivation ("hardened mode").
 * With a passphrase, a phished derivation signature alone is not enough to rebuild the keys.
 */
async function passphraseKey(passphrase: string, wallet: string) {
  return scryptAsync(utf8ToBytes(passphrase.normalize("NFKC")), utf8ToBytes(`quantum-passport/v1/passphrase/${wallet}`), {
    N: 2 ** 16,
    r: 8,
    p: 1,
    dkLen: 32,
  });
}

/**
 * Derive the 32-byte master secret from a deterministic Ed25519 signature over `derivationMessage`.
 *
 * Why this survives a broken Ed25519: an attacker who recovers the signing scalar from the public key
 * still lacks the hidden nonce prefix (the second half of SHA-512(seed)), so they cannot reproduce
 * this deterministic signature on a message that was never published.
 */
export async function deriveMasterFromSignature(params: {
  signature: Uint8Array;
  wallet: string;
  keySet: number;
  passphrase?: string;
}): Promise<Uint8Array> {
  const { signature, wallet, keySet, passphrase } = params;
  if (signature.length !== 64) throw new Error("Expected a 64-byte Ed25519 signature");
  const hardened = Boolean(passphrase);
  if (hardened && [...passphrase!.normalize("NFKC")].length < HARDENED_PASSPHRASE_MIN) {
    throw new Error(`Use a passphrase of at least ${HARDENED_PASSPHRASE_MIN} characters`);
  }
  const ikm = hardened ? concatBytes(signature, await passphraseKey(passphrase!, wallet)) : signature;
  const info = utf8ToBytes(`master|${wallet}|ks${keySet}|${hardened ? "hardened" : "standard"}`);
  return hkdf(sha256, ikm, MASTER_SALT, info, 32);
}

const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

function bytesToBigInt(bytes: Uint8Array) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

function bigIntTo32(n: bigint) {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

/**
 * Canonical r || s for a secp256k1 signature: s moved to the lower half of the curve order.
 * Wallets that differ only in how they encode s (or the recovery byte) then derive the same keys.
 */
export function normalizeEcdsaRS(rs: Uint8Array): Uint8Array {
  if (rs.length !== 64) throw new Error("Expected a 64-byte r||s signature");
  const r = bytesToBigInt(rs.subarray(0, 32));
  let s = bytesToBigInt(rs.subarray(32));
  if (r === 0n || r >= SECP256K1_N || s === 0n || s >= SECP256K1_N) throw new Error("Invalid secp256k1 signature");
  if (s > SECP256K1_N >> 1n) s = SECP256K1_N - s;
  return concatBytes(rs.slice(0, 32), bigIntTo32(s));
}

/** scrypt N=2^16, r=8, p=4. On Ethereum and Bitcoin the passphrase is what a quantum attacker must guess, so it gets more work than hardened mode. */
const ECDSA_PASSPHRASE_KDF = { N: 2 ** 16, r: 8, p: 4, dkLen: 32 } as const;

/**
 * Derive the master secret on Ethereum or Bitcoin from a deterministic ECDSA signature plus a passphrase.
 *
 * Why the passphrase is required: RFC 6979 nonces are computed from the private key and the message.
 * Whoever recovers the private key from the public key (Shor's algorithm) can recompute this signature,
 * so unlike Ed25519 the signature is not a secret against a quantum attacker. The passphrase is.
 * The signature still binds the keys to the wallet, so a stolen passphrase alone is useless today.
 */
export async function deriveMasterFromEcdsaSignature(params: {
  chain: "eth" | "btc";
  rs: Uint8Array;
  wallet: string;
  keySet: number;
  passphrase: string;
  onProgress?: (p: number) => void;
}): Promise<Uint8Array> {
  const { chain, wallet, keySet, onProgress } = params;
  const passphrase = params.passphrase.normalize("NFKC");
  if ([...passphrase].length < ECDSA_PASSPHRASE_MIN) throw new Error(`Use a passphrase of at least ${ECDSA_PASSPHRASE_MIN} characters`);
  const rs = normalizeEcdsaRS(params.rs);
  const stretched = await scryptAsync(utf8ToBytes(passphrase), utf8ToBytes(`quantum-passport/v1/passphrase/${chain}/${wallet}`), { ...ECDSA_PASSPHRASE_KDF, onProgress });
  const info = utf8ToBytes(`master|${chain}|${wallet}|ks${keySet}|passphrase`);
  return hkdf(sha256, concatBytes(rs, stretched), MASTER_SALT, info, 32);
}

const PASSPHRASE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** A random 100-bit passphrase in five groups of four (Crockford base32), e.g. "7KQM-3XW9-HT2R-D8NV-P4CJ". */
export function generatePassphrase(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  const chars = Array.from(bytes, (b) => PASSPHRASE_ALPHABET[b & 31]);
  return [0, 4, 8, 12, 16].map((i) => chars.slice(i, i + 4).join("")).join("-");
}

/** Fallback for wallets that do not sign deterministically (for example MPC wallets). */
export function randomMaster(): Uint8Array {
  const out = new Uint8Array(32);
  crypto.getRandomValues(out);
  return out;
}

export function schemeSeed(master: Uint8Array, scheme: SchemeKey, keySet: number, length: number): Uint8Array {
  if (master.length !== 32) throw new Error("Expected a 32-byte master secret");
  return hkdf(sha256, master, undefined, utf8ToBytes(`quantum-passport/v1/${scheme}/ks${keySet}`), length);
}

export interface KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface PassportKeys {
  mldsa44: KeyPair;
  slhdsa128s: KeyPair;
}

/**
 * Deterministically generate the passport's post-quantum key pairs from the master secret. `onKey` runs after each
 * pair is generated (progress UIs), and is awaited so the page can paint between the two.
 */
export async function generatePassportKeys(master: Uint8Array, keySet: number, onKey?: (scheme: SchemeKey) => void | Promise<void>): Promise<PassportKeys> {
  const [{ ml_dsa44 }, { slh_dsa_sha2_128s }] = await Promise.all([
    import("@noble/post-quantum/ml-dsa.js"),
    import("@noble/post-quantum/slh-dsa.js"),
  ]);
  const mldsa44 = ml_dsa44.keygen(schemeSeed(master, "mldsa44", keySet, 32));
  await onKey?.("mldsa44");
  const slhdsa128s = slh_dsa_sha2_128s.keygen(schemeSeed(master, "slhdsa128s", keySet, 48));
  await onKey?.("slhdsa128s");
  return { mldsa44, slhdsa128s };
}

function popMessage(wallet: string, rootB58: string) {
  return utf8ToBytes(`quantum-passport/v1/proof-of-possession|${wallet}|${rootB58}`);
}

/** ML-DSA-44 signature proving the holder controls the committed keys. */
export async function signProofOfPossession(keys: PassportKeys, wallet: string, rootB58: string) {
  const { ml_dsa44 } = await import("@noble/post-quantum/ml-dsa.js");
  return ml_dsa44.sign(popMessage(wallet, rootB58), keys.mldsa44.secretKey);
}

export async function verifyProofOfPossession(publicKey: Uint8Array, signature: Uint8Array, wallet: string, rootB58: string) {
  const { ml_dsa44 } = await import("@noble/post-quantum/ml-dsa.js");
  return ml_dsa44.verify(signature, popMessage(wallet, rootB58), publicKey);
}
