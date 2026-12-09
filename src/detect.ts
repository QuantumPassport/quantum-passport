import { detectBitcoinAddress } from "./bitcoin/address.js";
import type { ChainId } from "./chains.js";
import { isBase58OfLength } from "./encoding.js";

export type DetectedChain = "solana" | "bitcoin" | "ethereum";

/** Identify which chain an address belongs to, or null if it is not a valid mainnet address. */
export function detectChain(input: string): DetectedChain | null {
  const value = input.trim();
  if (!value) return null;
  if (/^0x[0-9a-fA-F]{40}$/.test(value)) return "ethereum";
  if (detectBitcoinAddress(value)) return "bitcoin";
  if (isBase58OfLength(value, 32)) return "solana";
  return null;
}

/** Passport chain id for an address, or null if it isn't a valid mainnet address on a supported chain. */
export function chainOfAddress(input: string): ChainId | null {
  const detected = detectChain(input);
  return detected === "solana" ? "sol" : detected === "ethereum" ? "eth" : detected === "bitcoin" ? "btc" : null;
}

export function looksLikeTestnetBitcoin(input: string) {
  return /^(tb1|bcrt1|[mn2])/i.test(input.trim());
}
