/**
 * SegWit address encoder (BIP-173 / BIP-350). The matching decoder is `decodeSegwit` in ./address.
 */

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const BECH32_CONST = 1;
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

/** Regroup bytes into 5-bit words, zero-padding the last one. */
function toWords(bytes: Uint8Array) {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  for (const byte of bytes) {
    acc = ((acc << 8) | byte) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push((acc >> bits) & 31);
    }
  }
  if (bits > 0) out.push((acc << (5 - bits)) & 31);
  return out;
}

/**
 * Encode a witness program as a SegWit address: Bech32 for version 0, Bech32m for versions 1–16.
 * The HRP is lowercased ("bc" for mainnet). Throws on an invalid HRP, version or program length.
 */
export function encodeSegwitAddress(hrp: string, version: number, program: Uint8Array): string {
  const prefix = hrp.toLowerCase();
  if (!/^[\x21-\x7e]{1,83}$/.test(prefix)) throw new Error("Invalid human-readable part");
  if (!Number.isInteger(version) || version < 0 || version > 16) throw new Error("Witness version must be 0-16");
  if (program.length < 2 || program.length > 40) throw new Error("Witness program must be 2-40 bytes");
  if (version === 0 && program.length !== 20 && program.length !== 32) {
    throw new Error("Version 0 witness programs must be 20 or 32 bytes");
  }
  const data = [version, ...toWords(program)];
  const mod = polymod([...hrpExpand(prefix), ...data, 0, 0, 0, 0, 0, 0]) ^ (version === 0 ? BECH32_CONST : BECH32M_CONST);
  const checksum = Array.from({ length: 6 }, (_, i) => (mod >>> (5 * (5 - i))) & 31);
  const address = `${prefix}1${[...data, ...checksum].map((d) => CHARSET[d]).join("")}`;
  if (address.length > 90) throw new Error("Address exceeds 90 characters");
  return address;
}
