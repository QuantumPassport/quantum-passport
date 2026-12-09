import { sha256 } from "@noble/hashes/sha2.js";
import bs58 from "bs58";
import type { BitcoinAddressType } from "../types.js";

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const BECH32M_CONST = 0x2bc830a3;

function polymod(values: number[]) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GENERATORS[i];
  }
  return chk >>> 0;
}

function hrpExpand(hrp: string) {
  const chars = [...hrp].map((c) => c.charCodeAt(0));
  return [...chars.map((c) => c >> 5), 0, ...chars.map((c) => c & 31)];
}

function convertBits(data: number[], from: number, to: number) {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  const maxv = (1 << to) - 1;
  for (const value of data) {
    acc = (acc << from) | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & maxv);
    }
  }
  if (bits >= from || ((acc << (to - bits)) & maxv)) return null;
  return out;
}

/** Decode and validate a mainnet SegWit address (BIP-173 / BIP-350). */
export function decodeSegwit(address: string): { version: number; program: Uint8Array } | null {
  if (address !== address.toLowerCase() && address !== address.toUpperCase()) return null;
  const addr = address.toLowerCase();
  const pos = addr.lastIndexOf("1");
  if (pos < 1 || pos + 7 > addr.length || addr.length > 90) return null;
  const hrp = addr.slice(0, pos);
  if (hrp !== "bc") return null;
  const data: number[] = [];
  for (const c of addr.slice(pos + 1)) {
    const d = CHARSET.indexOf(c);
    if (d === -1) return null;
    data.push(d);
  }
  const check = polymod([...hrpExpand(hrp), ...data]);
  const payload = data.slice(0, -6);
  if (payload.length < 1) return null;
  const version = payload[0];
  if (version > 16) return null;
  if ((version === 0 && check !== 1) || (version !== 0 && check !== BECH32M_CONST)) return null;
  const program = convertBits(payload.slice(1), 5, 8);
  if (!program || program.length < 2 || program.length > 40) return null;
  if (version === 0 && program.length !== 20 && program.length !== 32) return null;
  return { version, program: new Uint8Array(program) };
}

/** Decode and validate a mainnet Base58Check address. */
function decodeBase58Check(address: string): { version: number } | null {
  let raw: Uint8Array;
  try {
    raw = bs58.decode(address);
  } catch {
    return null;
  }
  if (raw.length !== 25) return null;
  const checksum = sha256(sha256(raw.subarray(0, 21))).subarray(0, 4);
  for (let i = 0; i < 4; i++) if (checksum[i] !== raw[21 + i]) return null;
  return { version: raw[0] };
}

export function detectBitcoinAddress(address: string): BitcoinAddressType | null {
  const trimmed = address.trim();
  if (/^bc1/i.test(trimmed)) {
    const decoded = decodeSegwit(trimmed);
    if (!decoded) return null;
    if (decoded.version === 0) return decoded.program.length === 20 ? "p2wpkh" : "p2wsh";
    if (decoded.version === 1 && decoded.program.length === 32) return "p2tr";
    return "segwit-future";
  }
  if (/^[13]/.test(trimmed)) {
    const decoded = decodeBase58Check(trimmed);
    if (!decoded) return null;
    if (decoded.version === 0x00) return "p2pkh";
    if (decoded.version === 0x05) return "p2sh";
  }
  return null;
}

export const BITCOIN_TYPE_LABELS: Record<BitcoinAddressType, { name: string; short: string; hashesKey: boolean }> = {
  p2pkh: { name: "Legacy (P2PKH)", short: "Legacy", hashesKey: true },
  p2sh: { name: "Script hash (P2SH)", short: "P2SH", hashesKey: true },
  p2wpkh: { name: "Native SegWit (P2WPKH)", short: "SegWit", hashesKey: true },
  p2wsh: { name: "SegWit script (P2WSH)", short: "P2WSH", hashesKey: true },
  p2tr: { name: "Taproot (P2TR)", short: "Taproot", hashesKey: false },
  "segwit-future": { name: "Future SegWit version", short: "SegWit v2+", hashesKey: false },
};
