/**
 * Known-answer test vectors: fixed test wallets sign the derivation message, and every intermediate value of the
 * derivation is recorded. `test-vectors/v1.json` holds the frozen output; `vectors.test.ts` recomputes it.
 * Never use these wallets for anything real: their secret keys are published here.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { addressesForPublicKey, signBitcoinMessage } from "../bitcoin/message.js";
import type { ChainId } from "../chains.js";
import { fromBase64, fromHex, toBase58, toBase64, toHex } from "../encoding.js";
import { publicKeyToAddress } from "../ethereum/address.js";
import { personalMessageHash } from "../ethereum/eip191.js";
import { commitMemo, fingerprint, passportCommitment } from "../pq/commitment.js";
import { derivationMessageFor, deriveMasterFromEcdsaSignature, deriveMasterFromSignature, generatePassportKeys, schemeSeed } from "../pq/derive.js";
import { derivationInput } from "../signatures.js";

export interface VectorInput {
  name: string;
  chain: ChainId;
  /** Test wallet secret key (hex): an Ed25519 seed on Solana, a secp256k1 private key on Ethereum and Bitcoin. */
  walletSecretKey: string;
  keySet: number;
  passphrase: string | null;
}

export interface Vector extends VectorInput {
  wallet: string;
  message: string;
  /** What the wallet returns: hex on Solana and Ethereum, base64 on Bitcoin (as wallets print it). */
  signature: string;
  derivationInput: string;
  master: string;
  mldsa44: { seed: string; publicKeyBytes: number; publicKeySha256: string };
  slhdsa128s: { seed: string; publicKey: string };
  leaves: string[];
  root: string;
  rootBase58: string;
  fingerprint: string;
  memo: string;
}

/** The secret key 0x01, 0x02, … 0x20 used by every test wallet. */
export const TEST_SECRET_KEY = toHex(Uint8Array.from({ length: 32 }, (_, i) => i + 1));

export const VECTOR_INPUTS: VectorInput[] = [
  { name: "solana-standard", chain: "sol", walletSecretKey: TEST_SECRET_KEY, keySet: 1, passphrase: null },
  { name: "solana-key-set-2", chain: "sol", walletSecretKey: TEST_SECRET_KEY, keySet: 2, passphrase: null },
  { name: "solana-hardened", chain: "sol", walletSecretKey: TEST_SECRET_KEY, keySet: 1, passphrase: "correct horse battery" },
  { name: "ethereum", chain: "eth", walletSecretKey: TEST_SECRET_KEY, keySet: 1, passphrase: "7KQM-3XW9-HT2R-D8NV-P4CJ" },
  { name: "bitcoin-p2wpkh", chain: "btc", walletSecretKey: TEST_SECRET_KEY, keySet: 1, passphrase: "7KQM-3XW9-HT2R-D8NV-P4CJ" },
];

/** Sign the derivation message the way each chain's wallets do, and return the wallet address and raw signature. */
function walletSign(chain: ChainId, secretKey: Uint8Array, keySet: number): { wallet: string; message: string; raw: Uint8Array } {
  if (chain === "sol") {
    const wallet = toBase58(ed25519.getPublicKey(secretKey));
    const message = derivationMessageFor("sol", wallet, keySet);
    return { wallet, message, raw: ed25519.sign(new TextEncoder().encode(message), secretKey) };
  }
  if (chain === "eth") {
    const wallet = publicKeyToAddress(secp256k1.getPublicKey(secretKey, false));
    const message = derivationMessageFor("eth", wallet, keySet);
    // personal_sign: r || s || v, with v = 27 + recovery id.
    const rec = secp256k1.sign(personalMessageHash(message), secretKey, { prehash: false, format: "recovered" });
    const raw = new Uint8Array(65);
    raw.set(rec.subarray(1), 0);
    raw[64] = 27 + rec[0];
    return { wallet, message, raw };
  }
  const wallet = addressesForPublicKey(secp256k1.getPublicKey(secretKey, true)).p2wpkh;
  const message = derivationMessageFor("btc", wallet, keySet);
  return { wallet, message, raw: signBitcoinMessage(message, secretKey, "p2wpkh") };
}

export async function computeVector(input: VectorInput): Promise<Vector> {
  const { chain, keySet } = input;
  const { wallet, message, raw } = walletSign(chain, fromHex(input.walletSecretKey), keySet);
  const signatureText = chain === "btc" ? toBase64(raw) : toHex(raw);
  const signedBytes = chain === "btc" ? fromBase64(signatureText) : raw;
  const inputBytes = derivationInput(chain, signedBytes);
  const master =
    chain === "sol"
      ? await deriveMasterFromSignature({ signature: inputBytes, wallet, keySet, passphrase: input.passphrase ?? undefined })
      : await deriveMasterFromEcdsaSignature({ chain, rs: inputBytes, wallet, keySet, passphrase: input.passphrase ?? "" });
  const keys = await generatePassportKeys(master, keySet);
  const commitment = passportCommitment(keys);
  return {
    ...input,
    wallet,
    message,
    signature: signatureText,
    derivationInput: toHex(inputBytes),
    master: toHex(master),
    mldsa44: {
      seed: toHex(schemeSeed(master, "mldsa44", keySet, 32)),
      publicKeyBytes: keys.mldsa44.publicKey.length,
      publicKeySha256: toHex(sha256(keys.mldsa44.publicKey)),
    },
    slhdsa128s: { seed: toHex(schemeSeed(master, "slhdsa128s", keySet, 48)), publicKey: toHex(keys.slhdsa128s.publicKey) },
    leaves: commitment.leaves.map((l) => toHex(l.leaf)),
    root: toHex(commitment.root),
    rootBase58: commitment.rootB58,
    fingerprint: fingerprint(commitment.root),
    memo: commitMemo(commitment.rootB58, keySet),
  };
}
