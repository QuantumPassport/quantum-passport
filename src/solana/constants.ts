export const PROGRAM_IDS = {
  system: "11111111111111111111111111111111",
  memo: "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
  noop: "noopb9bkMVfRPU8AsbpTUg8AQkHtKwMYZiFUjNRtMmV",
  computeBudget: "ComputeBudget111111111111111111111111111111",
  bpfUpgradeable: "BPFLoaderUpgradeab1e11111111111111111111111",
  bpfLoader2: "BPFLoader2111111111111111111111111111111111",
  bpfLoader1: "BPFLoader1111111111111111111111111111111111",
  loaderV4: "LoaderV411111111111111111111111111111111111",
  token: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
  token2022: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
  stake: "Stake11111111111111111111111111111111111111",
} as const;

export const WSOL_MINT = "So11111111111111111111111111111111111111112";

/**
 * Public "beacon" every passport commitment references (read-only, via the SPL Noop program),
 * so the registry can be listed with one `getSignaturesForAddress` call.
 * It is a PDA of the Memo program with seeds ["quantum-passport", "registry", "v1"]:
 * no private key exists for it, so nobody controls it. Verified in tests.
 */
export const REGISTRY_BEACON = "9oeFnKLp3VQVJwuc1kn4vh6dfVxSPKUV4YmLkYgdzB7Q";
export const REGISTRY_BEACON_SEEDS = ["quantum-passport", "registry", "v1"] as const;

/** Compute budget for a commitment transaction (memo ~37k CU + noop). */
export const COMMIT_COMPUTE_UNITS = 60_000;
