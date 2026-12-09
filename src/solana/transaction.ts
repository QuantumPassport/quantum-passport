import { Buffer } from "buffer";
import { ComputeBudgetProgram, PublicKey, TransactionInstruction, TransactionMessage, VersionedTransaction } from "@solana/web3.js";
import { COMMIT_COMPUTE_UNITS, PROGRAM_IDS, REGISTRY_BEACON } from "./constants.js";

/** Priority fee the official app adds on Solana mainnet, in micro-lamports per compute unit. */
export const MAINNET_PRIORITY_FEE_MICRO_LAMPORTS = 100_000;

/**
 * Build the unsigned registry transaction:
 *  1. compute budget (and, when `priorityFeeMicroLamports` is set, a priority fee; the app sets it on mainnet)
 *  2. SPL Memo signed by the wallet, carrying the commitment
 *  3. SPL Noop referencing the registry beacon read-only, so the registry can be listed
 * Uses only canonical SPL programs; nothing is transferred and nothing is writable except the fee payer.
 */
export function buildRegistryTransaction(params: {
  payer: string;
  memo: string;
  blockhash: string;
  priorityFeeMicroLamports?: number;
}): Uint8Array {
  const payer = new PublicKey(params.payer);
  const instructions = [
    ComputeBudgetProgram.setComputeUnitLimit({ units: COMMIT_COMPUTE_UNITS }),
    ...(params.priorityFeeMicroLamports ? [ComputeBudgetProgram.setComputeUnitPrice({ microLamports: params.priorityFeeMicroLamports })] : []),
    new TransactionInstruction({
      programId: new PublicKey(PROGRAM_IDS.memo),
      keys: [{ pubkey: payer, isSigner: true, isWritable: false }],
      data: Buffer.from(params.memo, "utf8"),
    }),
    new TransactionInstruction({
      programId: new PublicKey(PROGRAM_IDS.noop),
      keys: [{ pubkey: new PublicKey(REGISTRY_BEACON), isSigner: false, isWritable: false }],
      data: Buffer.from("QPASS1", "utf8"),
    }),
  ];
  const message = new TransactionMessage({ payerKey: payer, recentBlockhash: params.blockhash, instructions }).compileToV0Message();
  return new VersionedTransaction(message).serialize();
}
