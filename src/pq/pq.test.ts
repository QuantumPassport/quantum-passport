import { ed25519 } from "@noble/curves/ed25519.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hexToBytes } from "@noble/hashes/utils.js";
import { PublicKey } from "@solana/web3.js";
import { describe, expect, it } from "vitest";
import { toBase58, toHex, utf8 } from "../encoding.js";
import { REGISTRY_BEACON, REGISTRY_BEACON_SEEDS, PROGRAM_IDS } from "../solana/constants.js";
import { BACKUP_PASSWORD_MIN, createBackup, openBackup, parseBackupFile } from "./backup.js";
import { commitMemo, fingerprint, leafHash, merkleRoot, parseMemo, passportCommitment, REVOKE_MEMO } from "./commitment.js";
import {
  deriveMasterFromEcdsaSignature,
  deriveMasterFromSignature,
  derivationMessage,
  ECDSA_PASSPHRASE_MIN,
  generatePassportKeys,
  HARDENED_PASSPHRASE_MIN,
  normalizeEcdsaRS,
  signProofOfPossession,
  verifyProofOfPossession,
} from "./derive.js";

// Fixed test wallet: Ed25519 secret seed 0x01..0x20.
const seed = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const walletPub = ed25519.getPublicKey(seed);
const wallet = toBase58(walletPub);

describe("derivation", () => {
  it("message is stable, ASCII and bound to wallet + key set", () => {
    const msg = derivationMessage(wallet, 1);
    expect(msg).toContain(`Wallet: ${wallet}`);
    expect(msg).toContain("Key set: 1");
    expect(/^[\x0a\x20-\x7e]+$/.test(msg)).toBe(true);
    expect(derivationMessage(wallet, 2)).not.toEqual(msg);
  });

  it("Ed25519 signatures are deterministic, so the master secret is reproducible", async () => {
    const message = utf8(derivationMessage(wallet, 1));
    const sigA = ed25519.sign(message, seed);
    const sigB = ed25519.sign(message, seed);
    expect(toHex(sigA)).toEqual(toHex(sigB));
    expect(ed25519.verify(sigA, message, walletPub)).toBe(true);

    const masterA = await deriveMasterFromSignature({ signature: sigA, wallet, keySet: 1 });
    const masterB = await deriveMasterFromSignature({ signature: sigB, wallet, keySet: 1 });
    expect(toHex(masterA)).toEqual(toHex(masterB));
    expect(masterA.length).toBe(32);
  });

  it("a passphrase changes the master secret (hardened mode)", async () => {
    const sig = ed25519.sign(utf8(derivationMessage(wallet, 1)), seed);
    const plain = await deriveMasterFromSignature({ signature: sig, wallet, keySet: 1 });
    const hardened = await deriveMasterFromSignature({ signature: sig, wallet, keySet: 1, passphrase: "correct horse" });
    expect(toHex(plain)).not.toEqual(toHex(hardened));
  });

  it("hardened mode refuses a passphrase shorter than the UI minimum", async () => {
    const sig = ed25519.sign(utf8(derivationMessage(wallet, 1)), seed);
    const short = "x".repeat(HARDENED_PASSPHRASE_MIN - 1);
    await expect(deriveMasterFromSignature({ signature: sig, wallet, keySet: 1, passphrase: short })).rejects.toThrow(/at least/);
  });

  it("generates the same post-quantum keys and commitment from the same master", async () => {
    const sig = ed25519.sign(utf8(derivationMessage(wallet, 1)), seed);
    const master = await deriveMasterFromSignature({ signature: sig, wallet, keySet: 1 });
    const k1 = await generatePassportKeys(master, 1);
    const k2 = await generatePassportKeys(master, 1);
    expect(k1.mldsa44.publicKey.length).toBe(1312);
    expect(k1.slhdsa128s.publicKey.length).toBe(32);
    expect(toHex(k1.mldsa44.publicKey)).toEqual(toHex(k2.mldsa44.publicKey));
    expect(toHex(k1.slhdsa128s.publicKey)).toEqual(toHex(k2.slhdsa128s.publicKey));

    const c1 = passportCommitment(k1);
    const c2 = passportCommitment(k2);
    expect(c1.rootB58).toEqual(c2.rootB58);
    expect(c1.root.length).toBe(32);
    expect(fingerprint(c1.root)).toMatch(/^[0-9A-F]{4}( [0-9A-F]{4}){3}$/);

    const k3 = await generatePassportKeys(master, 2);
    expect(passportCommitment(k3).rootB58).not.toEqual(c1.rootB58);

    const pop = await signProofOfPossession(k1, wallet, c1.rootB58);
    expect(await verifyProofOfPossession(k1.mldsa44.publicKey, pop, wallet, c1.rootB58)).toBe(true);
    expect(await verifyProofOfPossession(k1.mldsa44.publicKey, pop, wallet, c2.rootB58 + "x")).toBe(false);
  });
});

describe("commitment", () => {
  it("leaves are domain separated by scheme id", () => {
    const pk = new Uint8Array(32).fill(5);
    expect(toHex(leafHash(1, pk))).not.toEqual(toHex(leafHash(2, pk)));
  });

  it("merkle root of a single leaf is the leaf", () => {
    const leaf = leafHash(1, new Uint8Array(32));
    expect(toHex(merkleRoot([leaf]))).toEqual(toHex(leaf));
  });

  it("memo round-trips, including the RPC's formatted memo field", () => {
    const root = toBase58(new Uint8Array(32).fill(9));
    const memo = commitMemo(root, 3);
    expect(parseMemo(memo)).toEqual({ kind: "commit", keySet: 3, root });
    expect(parseMemo(`[${memo.length}] ${memo}`)).toEqual({ kind: "commit", keySet: 3, root });
    expect(parseMemo(`[5] hello; [${memo.length}] ${memo}`)).toEqual({ kind: "commit", keySet: 3, root });
    expect(parseMemo(REVOKE_MEMO)).toEqual({ kind: "revoke" });
    expect(parseMemo("QPASS1|commit|ks0|abc")).toBeNull();
    expect(parseMemo("QPASS1|revokeX")).toBeNull();
    expect(parseMemo(null)).toBeNull();
  });
});

describe("backup", () => {
  it("encrypts and decrypts the master secret; wrong password and tampering fail", async () => {
    const master = Uint8Array.from({ length: 32 }, (_, i) => 255 - i);
    const commitment = toBase58(new Uint8Array(32).fill(1));
    const file = await createBackup(
      {
        master,
        wallet,
        keySet: 1,
        source: "wallet-signature",
        hardened: false,
        commitment,
        publicKeys: [{ scheme: "ML-DSA-44", publicKey: new Uint8Array(1312) }],
      },
      "a strong password",
    );
    const parsed = parseBackupFile(JSON.parse(JSON.stringify(file)));
    const opened = await openBackup(parsed, "a strong password");
    expect(toHex(opened.master)).toEqual(toHex(master));
    await expect(openBackup(parsed, "wrong password!")).rejects.toThrow(/Wrong password/);
    await expect(openBackup({ ...parsed, keySet: 2 }, "a strong password")).rejects.toThrow(/modified/);
    expect(() => parseBackupFile({ format: "nope" })).toThrow();
  });

  it("refuses a password shorter than the UI minimum", async () => {
    const contents = {
      master: new Uint8Array(32),
      wallet,
      keySet: 1,
      source: "wallet-signature" as const,
      hardened: false,
      commitment: toBase58(new Uint8Array(32).fill(1)),
      publicKeys: [],
    };
    await expect(createBackup(contents, "x".repeat(BACKUP_PASSWORD_MIN - 1))).rejects.toThrow(/at least/);
  });
});

describe("ECDSA derivation (Ethereum, Bitcoin)", () => {
  const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const ethWallet = "0x1d76Cf70Fd0DF3FE763ba2ba527e13f7b0DaAB37";
  // noble signs low-s; the high-s twin is the same signature as some wallets encode it.
  const lowS = secp256k1.sign(sha256(utf8("quantum-passport ecdsa test")), seed, { prehash: false, format: "compact" });
  const highS = new Uint8Array(64);
  highS.set(lowS.subarray(0, 32), 0);
  highS.set(hexToBytes((SECP256K1_N - BigInt(`0x${toHex(lowS.subarray(32))}`)).toString(16).padStart(64, "0")), 32);

  it("normalizes s to the lower half", () => {
    expect(toHex(normalizeEcdsaRS(highS))).toEqual(toHex(lowS));
    expect(toHex(normalizeEcdsaRS(lowS))).toEqual(toHex(lowS));
  });

  it("refuses a passphrase shorter than the minimum", async () => {
    const short = "x".repeat(ECDSA_PASSPHRASE_MIN - 1);
    await expect(deriveMasterFromEcdsaSignature({ chain: "eth", rs: lowS, wallet: ethWallet, keySet: 1, passphrase: short })).rejects.toThrow(/at least/);
  });

  it("derives the same master from either s encoding, and a different one from another passphrase", async () => {
    const params = { chain: "eth" as const, wallet: ethWallet, keySet: 1, passphrase: "correct horse battery" };
    const a = await deriveMasterFromEcdsaSignature({ ...params, rs: lowS });
    const b = await deriveMasterFromEcdsaSignature({ ...params, rs: highS });
    const c = await deriveMasterFromEcdsaSignature({ ...params, rs: lowS, passphrase: "correct horse stapler" });
    expect(toHex(a)).toEqual(toHex(b));
    expect(toHex(a)).not.toEqual(toHex(c));
    expect(a.length).toBe(32);
  });
});

describe("registry beacon", () => {
  it("is the Memo-program PDA for the documented seeds and has no private key", () => {
    const [pda] = PublicKey.findProgramAddressSync(
      REGISTRY_BEACON_SEEDS.map((s) => Buffer.from(s)),
      new PublicKey(PROGRAM_IDS.memo),
    );
    expect(pda.toBase58()).toEqual(REGISTRY_BEACON);
    expect(PublicKey.isOnCurve(pda.toBytes())).toBe(false);
  });
});
