/** Inputs and outputs of the exposure grading rules (`grading/score.ts`). */

export type AuthorityKind = "immutable" | "program-controlled" | "single-key";

export interface TokenHolding {
  mint: string;
  symbol: string;
  name: string;
  icon: string | null;
  amount: number;
  usdValue: number | null;
}

export interface ProgramInfo {
  loader: string;
  programData: string | null;
  authority: string | null;
  authorityKind: AuthorityKind;
  lastDeploySlot: number | null;
}

export type SolanaAddressKind = "wallet" | "pda" | "program" | "token-account" | "mint" | "other";

export interface SolanaScan {
  chain: "solana";
  address: string;
  kind: SolanaAddressKind;
  exists: boolean;
  onCurve: boolean;
  owner: string | null;
  solBalance: number;
  solPrice: number | null;
  tokens: TokenHolding[];
  tokenCount: number;
  stake: { count: number; sol: number } | null;
  totalUsd: number | null;
  /** Programs this key can upgrade. `null` when the check could not run. */
  upgradeAuthorityOf: { program: string; programData: string }[] | null;
  /** SPL Token mints this key can mint. `null` when the RPC does not allow the query. */
  mintAuthorityCount: number | null;
  program: ProgramInfo | null;
  lastActivity: number | null;
  scannedAt: number;
}

export type BitcoinAddressType = "p2pkh" | "p2sh" | "p2wpkh" | "p2wsh" | "p2tr" | "segwit-future";

export type BitcoinExposure = "exposed-at-rest" | "revealed-by-spend" | "hidden" | "empty" | "empty-used";

export interface RuneBalance {
  name: string;
  amount: string;
}

export interface BitcoinScan {
  chain: "bitcoin";
  address: string;
  type: BitcoinAddressType;
  exposure: BitcoinExposure;
  balanceSats: number;
  btcPrice: number | null;
  usd: number | null;
  txCount: number;
  fundedTxoCount: number;
  spentTxoCount: number;
  runes: RuneBalance[] | null;
  /** Set when the key is known to be public from elsewhere on-chain (e.g. an early pay-to-pubkey output). */
  knownExposure: string | null;
  scannedAt: number;
}

export type Severity = "critical" | "high" | "medium" | "low" | "good" | "info";

export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  detail: string;
}

export interface Action {
  id: string;
  title: string;
  detail: string;
  href?: string;
  external?: boolean;
  primary?: boolean;
}

export type Grade = "A" | "B" | "C" | "D" | "F" | "—";

export interface Assessment {
  score: number | null;
  grade: Grade;
  label: string;
  summary: string;
  findings: Finding[];
  actions: Action[];
}


export interface PassportPublic {
  number: number;
  wallet: string;
  root: string;
  keySet: number;
  signature: string;
  slot: number;
  blockTime: number | null;
  firstBlockTime: number | null;
  commits: number;
  revoked: boolean;
}
