import { scryptAsync } from "@noble/hashes/scrypt.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import { detectBitcoinAddress } from "../bitcoin/address.js";
import { type ChainId, isChainId } from "../chains.js";
import { fromBase64, isBase58OfLength, toBase64 } from "../encoding.js";
import { isEthAddress } from "../ethereum/address.js";
import type { MasterSource } from "./derive.js";

export const BACKUP_FORMAT = "quantum-passport-backup";

/** Minimum backup password length (the UI and the library enforce the same value). Opening older files isn't affected. */
export const BACKUP_PASSWORD_MIN = 10;

export interface BackupFile {
  format: typeof BACKUP_FORMAT;
  version: 1;
  /** Missing in files written before multi-chain support: those are Solana. */
  chain?: ChainId;
  wallet: string;
  keySet: number;
  source: MasterSource;
  hardened: boolean;
  commitment: string;
  publicKeys: { scheme: string; publicKey: string }[];
  proofOfPossession?: { scheme: "ML-DSA-44"; signature: string };
  kdf: { name: "scrypt"; N: number; r: number; p: number; dkLen: 32; salt: string };
  cipher: { name: "AES-256-GCM"; iv: string };
  ciphertext: string;
  createdAt: string;
}

export interface BackupContents {
  chain?: ChainId;
  wallet: string;
  keySet: number;
  source: MasterSource;
  hardened: boolean;
  commitment: string;
  publicKeys: { scheme: string; publicKey: Uint8Array }[];
  proofOfPossession?: Uint8Array;
}

/** scrypt N=2^16, r=8, p=2: same work as OWASP's N=2^17 setting with half the memory (friendlier to phones). */
const KDF = { name: "scrypt", N: 2 ** 16, r: 8, p: 2, dkLen: 32 } as const;

/**
 * Associated data bound to the ciphertext: wallet, key set and commitment, plus the chain outside Solana. Other fields
 * (source, hardened, public keys, createdAt) aren't bound. Solana keeps the original layout so older files still open.
 */
function associatedData(meta: { chain?: ChainId; wallet: string; keySet: number; commitment: string }) {
  const chain = meta.chain ?? "sol";
  return utf8ToBytes(`${BACKUP_FORMAT}|1|${meta.wallet}|${meta.keySet}|${meta.commitment}${chain === "sol" ? "" : `|${chain}`}`);
}

function validWallet(chain: ChainId, wallet: unknown) {
  if (typeof wallet !== "string") return false;
  if (chain === "eth") return isEthAddress(wallet);
  if (chain === "btc") return detectBitcoinAddress(wallet) !== null;
  return isBase58OfLength(wallet, 32);
}

async function aesKey(password: string, salt: Uint8Array, params: { N: number; r: number; p: number }, onProgress?: (p: number) => void) {
  const raw = await scryptAsync(utf8ToBytes(password.normalize("NFKC")), salt, { ...params, dkLen: 32, onProgress });
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

/** Encrypt the 32-byte master secret into a portable backup file. Wallet, key set and commitment are bound to the ciphertext. */
export async function createBackup(
  contents: BackupContents & { master: Uint8Array },
  password: string,
  onProgress?: (p: number) => void,
): Promise<BackupFile> {
  if (password.length < BACKUP_PASSWORD_MIN) throw new Error(`Use at least ${BACKUP_PASSWORD_MIN} characters`);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await aesKey(password, salt, KDF, onProgress);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: associatedData(contents) },
      key,
      new Uint8Array(contents.master),
    ),
  );
  return {
    format: BACKUP_FORMAT,
    version: 1,
    chain: contents.chain ?? "sol",
    wallet: contents.wallet,
    keySet: contents.keySet,
    source: contents.source,
    hardened: contents.hardened,
    commitment: contents.commitment,
    publicKeys: contents.publicKeys.map((k) => ({ scheme: k.scheme, publicKey: toBase64(k.publicKey) })),
    proofOfPossession: contents.proofOfPossession
      ? { scheme: "ML-DSA-44", signature: toBase64(contents.proofOfPossession) }
      : undefined,
    kdf: { ...KDF, salt: toBase64(salt) },
    cipher: { name: "AES-256-GCM", iv: toBase64(iv) },
    ciphertext: toBase64(ciphertext),
    createdAt: new Date().toISOString(),
  };
}

/** Validate an untrusted parsed JSON value as a backup file. */
export function parseBackupFile(value: unknown): BackupFile {
  const v = value as Partial<BackupFile> | null;
  const fail = (why: string): never => {
    throw new Error(`Not a valid Quantum Passport backup (${why})`);
  };
  if (!v || typeof v !== "object") fail("not an object");
  if (v!.format !== BACKUP_FORMAT || v!.version !== 1) fail("unknown format");
  if (v!.chain !== undefined && !isChainId(v!.chain)) fail("unknown chain");
  if (!validWallet(v!.chain ?? "sol", v!.wallet)) fail("bad wallet");
  if (!Number.isInteger(v!.keySet) || v!.keySet! < 1) fail("bad key set");
  if (typeof v!.commitment !== "string" || !isBase58OfLength(v!.commitment, 32)) fail("bad commitment");
  const kdf = v!.kdf;
  if (!kdf || kdf.name !== "scrypt" || ![2 ** 14, 2 ** 15, 2 ** 16, 2 ** 17].includes(kdf.N) || kdf.r !== 8 || kdf.p < 1 || kdf.p > 4)
    fail("unsupported key stretching");
  if (!v!.cipher || v!.cipher.name !== "AES-256-GCM") fail("unsupported cipher");
  if (typeof v!.ciphertext !== "string") fail("missing ciphertext");
  return v as BackupFile;
}

/** Decrypt a backup. Throws if the password is wrong or the file was modified. */
export async function openBackup(file: BackupFile, password: string, onProgress?: (p: number) => void) {
  const key = await aesKey(password, fromBase64(file.kdf.salt), file.kdf, onProgress);
  let master: Uint8Array;
  try {
    master = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: new Uint8Array(fromBase64(file.cipher.iv)), additionalData: associatedData(file) },
        key,
        new Uint8Array(fromBase64(file.ciphertext)),
      ),
    );
  } catch {
    throw new Error("Wrong password, or the file has been modified");
  }
  if (master.length !== 32) throw new Error("Backup contents are invalid");
  return { master, file };
}

export function backupFileName(wallet: string, keySet: number, chain: ChainId = "sol") {
  return `quantum-passport-${chain === "sol" ? "" : `${chain}-`}${wallet.slice(0, 6)}-ks${keySet}.json`;
}
