import { describe, expect, it } from "vitest";
import { detectBitcoinAddress } from "../bitcoin/address.js";
import { detectChain } from "../detect.js";
import type { EthScan } from "../ethereum/types.js";
import { assessBitcoin, assessEthereum, assessSolana } from "./score.js";
import type { BitcoinScan, PassportPublic, SolanaScan } from "../types.js";

describe("address detection", () => {
  it("recognises Bitcoin address types and rejects bad checksums", () => {
    expect(detectBitcoinAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")).toBe("p2pkh");
    expect(detectBitcoinAddress("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")).toBe("p2sh");
    expect(detectBitcoinAddress("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")).toBe("p2wpkh");
    expect(detectBitcoinAddress("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")).toBe("p2tr");
    expect(detectBitcoinAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")).toBeNull();
    expect(detectBitcoinAddress("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdx")).toBeNull();
  });

  it("detects the chain", () => {
    expect(detectChain("JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4")).toBe("solana");
    expect(detectChain("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")).toBe("bitcoin");
    expect(detectChain("not an address")).toBeNull();
  });
});

const baseSolana: SolanaScan = {
  chain: "solana",
  address: "11111111111111111111111111111111",
  kind: "wallet",
  exists: true,
  onCurve: true,
  owner: "11111111111111111111111111111111",
  solBalance: 2,
  solPrice: 60,
  tokens: [],
  tokenCount: 0,
  stake: null,
  totalUsd: 120,
  upgradeAuthorityOf: [],
  mintAuthorityCount: 0,
  program: null,
  lastActivity: null,
  scannedAt: 0,
};

const solPassport: PassportPublic = {
  number: 1,
  wallet: baseSolana.address,
  root: "x",
  keySet: 1,
  signature: "s",
  slot: 1,
  blockTime: 1,
  firstBlockTime: 1,
  commits: 1,
  revoked: false,
};

describe("solana assessment", () => {
  it("a plain wallet without a passport is a C", () => {
    const a = assessSolana(baseSolana, null);
    expect(a.grade).toBe("C");
    expect(a.findings.some((f) => f.id === "no-authority")).toBe(true);
    expect(a.actions[0].href).toBe("/passport");
  });

  it("a passport lifts a plain wallet to A", () => {
    const a = assessSolana(baseSolana, solPassport);
    expect(a.grade).toBe("A");
  });

  it("an upgrade authority without a passport is an F", () => {
    const a = assessSolana({ ...baseSolana, upgradeAuthorityOf: [{ program: "p", programData: "d" }] }, null);
    expect(a.grade).toBe("F");
    expect(a.findings.some((f) => f.severity === "critical")).toBe(true);
  });

  it("a skipped mint-authority check withholds the no-authority bonus and says so", () => {
    const a = assessSolana({ ...baseSolana, mintAuthorityCount: null }, null);
    expect(a.score).toBe(40);
    expect(a.grade).toBe("D");
    expect(a.findings.some((f) => f.id === "no-authority")).toBe(false);
    expect(a.findings.some((f) => f.id === "mint-unchecked")).toBe(true);
  });

  it("a passport holder with an upgrade authority isn't labelled as having no backup keys", () => {
    const a = assessSolana({ ...baseSolana, upgradeAuthorityOf: [{ program: "p", programData: "d" }] }, solPassport);
    expect(a.grade).toBe("C");
    expect(a.label).toBe("Program authority exposed");
  });
});

const baseEth: EthScan = {
  chain: "eth",
  address: "0x1d76Cf70Fd0DF3FE763ba2ba527e13f7b0DaAB37",
  kind: "eoa",
  nonce: 0,
  balanceWei: "1000000000000000000",
  balanceEth: 1,
  ethPrice: 3000,
  usd: 3000,
  exposure: "hidden",
  scannedAt: 0,
};

describe("ethereum assessment", () => {
  it("a passport holder is never told to go and register", () => {
    const a = assessEthereum(baseEth, { ...solPassport, wallet: baseEth.address });
    expect(a.label).toBe("Backup keys registered");
    expect(a.summary).not.toMatch(/register backup keys while you can/);
  });

  it("a hidden account without a passport is asked to register", () => {
    const a = assessEthereum(baseEth, null);
    expect(a.label).toBe("Hidden until you transact");
    expect(a.actions[0].href).toBe("/passport");
  });
});

const baseBitcoin: BitcoinScan = {
  chain: "bitcoin",
  address: "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
  type: "p2tr",
  exposure: "exposed-at-rest",
  balanceSats: 10_000_000,
  btcPrice: 50_000,
  usd: 5_000,
  txCount: 3,
  fundedTxoCount: 3,
  spentTxoCount: 0,
  runes: null,
  knownExposure: null,
  scannedAt: 0,
};

describe("bitcoin assessment", () => {
  it("taproot with funds is exposed", () => {
    expect(assessBitcoin(baseBitcoin).grade).toBe("D");
  });
  it("an unspent hashed address is hidden and caps at B", () => {
    expect(assessBitcoin({ ...baseBitcoin, type: "p2wpkh", exposure: "hidden" }).grade).toBe("B");
  });
  it("a key known from elsewhere is exposed even if never spent", () => {
    const a = assessBitcoin({ ...baseBitcoin, type: "p2pkh", exposure: "exposed-at-rest", knownExposure: "genesis" });
    expect(a.grade).toBe("D");
    expect(a.label).toBe("Key already public");
  });
  it("an empty address has no grade", () => {
    expect(assessBitcoin({ ...baseBitcoin, exposure: "empty", balanceSats: 0 }).grade).toBe("—");
  });
});
