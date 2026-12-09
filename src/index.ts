/**
 * Quantum Passport core.
 *
 * Everything needed to recreate a passport's post-quantum keys from a wallet signature, compute its on-chain
 * commitment, read the public registries on Solana, Ethereum and Bitcoin, and grade an address's quantum exposure.
 * See docs/specification.md for the byte-level description.
 */

// Chains and encodings
export * from "./chains.js";
export * from "./encoding.js";
export * from "./detect.js";

// Post-quantum keys: derivation, commitment, encrypted backup
export * from "./pq/schemes.js";
export * from "./pq/derive.js";
export * from "./pq/commitment.js";
export * from "./pq/backup.js";

// Wallet signatures
export * from "./signatures.js";

// Solana
export { PROGRAM_IDS, REGISTRY_BEACON, REGISTRY_BEACON_SEEDS, COMMIT_COMPUTE_UNITS } from "./solana/constants.js";
export { buildRegistryTransaction, MAINNET_PRIORITY_FEE_MICRO_LAMPORTS } from "./solana/transaction.js";

// Ethereum
export { toChecksumAddress, isEthAddress, publicKeyToAddress } from "./ethereum/address.js";
export { ETH_REGISTRY_BEACON, deriveEthBeacon, memoToCalldata, calldataToMemo } from "./ethereum/beacon.js";
export { personalMessageHash, recoverPersonalSigner } from "./ethereum/eip191.js";

// Bitcoin
export { detectBitcoinAddress, decodeSegwit } from "./bitcoin/address.js";
export { encodeSegwitAddress } from "./bitcoin/bech32.js";
export { BTC_REGISTRY_BEACON, btcBeaconWitnessScript, deriveBtcBeacon, opReturnMemo } from "./bitcoin/beacon.js";
export { bitcoinMessageHash, verifyBitcoinMessage } from "./bitcoin/message.js";

// Registry: shared numbering rules and readers for each chain
export * from "./registry/aggregate.js";
export { getSolanaRegistrySnapshot, getSolanaPassport, verifySolanaCommitTx, DEFAULT_SOLANA_RPC, type SolanaRegistryOptions, type SolanaRegistrySnapshot } from "./registry/solana.js";
export { getEthRegistrySnapshot, getEthPassport, aggregateEthTxs, DEFAULT_BLOCKSCOUT_API, type EthRegistryOptions, type EthRegistrySnapshot, type BlockscoutTx } from "./registry/ethereum.js";
export { getBtcRegistrySnapshot, getBtcPassport, aggregateBtcTxs, DEFAULT_ESPLORA_URLS, type BtcRegistryOptions, type BtcRegistrySnapshot, type EsploraTx } from "./registry/bitcoin.js";

// Exposure grading
export * from "./grading/score.js";
export type * from "./types.js";
export type { EthScan, EthExposure, EthAccountKind } from "./ethereum/types.js";
