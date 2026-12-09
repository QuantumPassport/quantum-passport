import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { parseMemo } from "../pq/commitment.js";
import { encodeSegwitAddress } from "./bech32.js";

const BEACON_TAG = "quantum-passport/registry/v1";
const OP_RETURN = 0x6a;
const OP_PUSHDATA1 = 0x4c;
const OP_PUSHDATA2 = 0x4d;

/** Witness script `OP_RETURN <"quantum-passport/registry/v1">`: it fails as soon as it is executed. */
export function btcBeaconWitnessScript(): Uint8Array {
  const tag = utf8ToBytes(BEACON_TAG);
  return concatBytes(Uint8Array.of(OP_RETURN, tag.length), tag);
}

/** Mainnet P2WSH address of `btcBeaconWitnessScript()`. */
export function deriveBtcBeacon(): string {
  return encodeSegwitAddress("bc", 0, sha256(btcBeaconWitnessScript()));
}

/**
 * Public address every Bitcoin commitment pays (a dust output next to the OP_RETURN memo), so the
 * registry can be listed from one address history. Provably unspendable: spending a P2WSH output means
 * executing its witness script, and this one starts with OP_RETURN. Equal to `deriveBtcBeacon()`
 * (verified in tests).
 */
export const BTC_REGISTRY_BEACON = "bc1q3yxu2fsra90gaxf7fw0kdzuju5qz59n8ash7u9ckwfmfrykqmecqk8sk8k";

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

/**
 * Passport memo carried by an OP_RETURN output, or null.
 * `scriptpubkeyHex` is the output script as hex (Esplora's `scriptpubkey`). Every opcode after OP_RETURN must
 * be a data push (direct 0x00–0x4b, OP_PUSHDATA1 or OP_PUSHDATA2); the pushes are joined, decoded as UTF-8
 * (invalid bytes replaced), trimmed of whitespace and NUL padding, and returned only if `parseMemo` accepts them.
 */
export function opReturnMemo(scriptpubkeyHex: string): string | null {
  const hex = scriptpubkeyHex.trim();
  if (hex.length < 4 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
  const script = hexToBytes(hex);
  if (script[0] !== OP_RETURN) return null;

  const chunks: Uint8Array[] = [];
  let i = 1;
  while (i < script.length) {
    const op = script[i++];
    let length: number;
    if (op <= 0x4b) {
      length = op;
    } else if (op === OP_PUSHDATA1) {
      if (i + 1 > script.length) return null;
      length = script[i];
      i += 1;
    } else if (op === OP_PUSHDATA2) {
      if (i + 2 > script.length) return null;
      length = script[i] | (script[i + 1] << 8);
      i += 2;
    } else {
      return null;
    }
    if (i + length > script.length) return null;
    chunks.push(script.subarray(i, i + length));
    i += length;
  }

  const text = utf8Decoder.decode(concatBytes(...chunks)).replace(/^[\s\u0000]+|[\s\u0000]+$/g, "");
  return parseMemo(text) ? text : null;
}
