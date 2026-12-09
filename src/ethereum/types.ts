/** Ethereum account facts read by the grading rules. */

export type EthAccountKind = "eoa" | "contract";

/**
 * - `exposed`: the account has sent transactions (or signed an EIP-7702 delegation), so its public key is on-chain.
 * - `hidden`: never sent anything but holds ETH; only the hash of the key (the address) is public.
 * - `empty`: no outgoing transactions and no balance.
 * - `contract`: contract code with no private key behind the address.
 */
export type EthExposure = "exposed" | "hidden" | "empty" | "contract";

export interface EthScan {
  chain: "eth";
  /** EIP-55 checksummed. */
  address: string;
  /** EOAs with an EIP-7702 delegation are reported as "eoa": their key still controls them. */
  kind: EthAccountKind;
  nonce: number;
  /** Decimal string; can exceed Number.MAX_SAFE_INTEGER. */
  balanceWei: string;
  balanceEth: number;
  ethPrice: number | null;
  usd: number | null;
  exposure: EthExposure;
  scannedAt: number;
}
