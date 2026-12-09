/**
 * Chains a passport can be issued on.
 *
 * Security note: only Solana's Ed25519 lets a wallet signature double as a post-quantum secret
 * (its nonce comes from a hidden seed half). ECDSA (Ethereum, Bitcoin messages) and BIP-340 nonces
 * are derived from the private key itself, so whoever breaks the key could recreate the signature.
 * On ETH and BTC a passphrase is therefore mandatory.
 */
export type ChainId = "sol" | "eth" | "btc";

export interface ChainInfo {
  id: ChainId;
  name: string;
  ticker: string;
  curve: string;
  /** Can the wallet signature alone recreate the post-quantum keys safely? */
  signatureIsSecret: boolean;
  /** How a commitment is written on this chain. */
  registration: string;
}

export const CHAINS: Record<ChainId, ChainInfo> = {
  sol: {
    id: "sol",
    name: "Solana",
    ticker: "SOL",
    curve: "Ed25519",
    signatureIsSecret: true,
    registration: "SPL Memo transaction",
  },
  eth: {
    id: "eth",
    name: "Ethereum",
    ticker: "ETH",
    curve: "secp256k1 (ECDSA)",
    signatureIsSecret: false,
    registration: "0-ETH transaction with calldata",
  },
  btc: {
    id: "btc",
    name: "Bitcoin",
    ticker: "BTC",
    curve: "secp256k1 (ECDSA / Schnorr)",
    signatureIsSecret: false,
    registration: "OP_RETURN transaction",
  },
};

export const CHAIN_IDS: ChainId[] = ["sol", "eth", "btc"];

export function isChainId(value: unknown): value is ChainId {
  return value === "sol" || value === "eth" || value === "btc";
}
