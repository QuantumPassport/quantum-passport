import { BITCOIN_TYPE_LABELS } from "../bitcoin/address.js";
import type { EthScan } from "../ethereum/types.js";
import type { Action, Assessment, BitcoinScan, Finding, Grade, PassportPublic, SolanaScan } from "../types.js";
import { formatNumber, formatUsd, padNumber } from "../format.js";

/**
 * Transparent, rule-based scoring. Every point comes from a finding the user can read;
 * the methodology is documented on /learn#methodology.
 */
export function gradeFor(score: number): Grade {
  if (score >= 85) return "A";
  if (score >= 70) return "B";
  if (score >= 55) return "C";
  if (score >= 40) return "D";
  return "F";
}

const clamp = (n: number) => Math.max(0, Math.min(100, Math.round(n)));

const PASSPORT_ACTION: Action = {
  id: "passport",
  title: "Create your Quantum Passport",
  detail: "Sign one free message to create post-quantum backup keys from your wallet, then register them on-chain. Your funds never move.",
  href: "/passport",
  primary: true,
};

export function assessSolana(scan: SolanaScan, passport: PassportPublic | null): Assessment {
  if (scan.kind === "program") return assessProgram(scan);
  if (scan.kind === "pda") return assessPda(scan);

  const findings: Finding[] = [];
  const actions: Action[] = [];
  let score = 40;

  findings.push({
    id: "pubkey",
    severity: "high",
    title: "Public key is on-chain",
    detail:
      "A Solana address is its Ed25519 public key. A large enough quantum computer could derive the private key from it, so every Solana wallet is exposed by design.",
  });

  if (scan.totalUsd != null && scan.totalUsd > 0) {
    findings.push({
      id: "value",
      severity: "info",
      title: `${formatUsd(scan.totalUsd)} controlled by this key`,
      detail: `${formatNumber(scan.solBalance)} SOL${scan.tokenCount ? ` and ${scan.tokenCount} token${scan.tokenCount === 1 ? "" : "s"}` : ""}${
        scan.stake?.count ? `, plus ${scan.stake.count} stake account${scan.stake.count === 1 ? "" : "s"} (${formatNumber(scan.stake.sol, 2)} SOL)` : ""
      }.`,
    });
  }

  const activePassport = passport && !passport.revoked ? passport : null;
  if (activePassport) {
    score += 45;
    findings.push({
      id: "passport",
      severity: "good",
      title: `Passport #${padNumber(activePassport.number)} committed`,
      detail: `Post-quantum backup keys (ML-DSA-44 + SLH-DSA-128s, key set ${activePassport.keySet}) are committed on-chain and ready to register with Solana's PQ Key Registry when it launches.`,
    });
  } else {
    findings.push({
      id: "no-passport",
      severity: "medium",
      title: passport?.revoked ? "Passport revoked" : "No post-quantum backup keys",
      detail:
        "Solana's plan lets wallets register post-quantum backup keys before Ed25519 is ever broken. This wallet hasn't committed any yet.",
    });
    actions.push(PASSPORT_ACTION);
  }

  const programs = scan.upgradeAuthorityOf ?? [];
  if (programs.length > 0) {
    score -= 25;
    findings.push({
      id: "upgrade-authority",
      severity: "critical",
      title: `Can upgrade ${programs.length} program${programs.length === 1 ? "" : "s"}`,
      detail:
        "This single key can replace the code of the programs below. Whoever derives it controls every account those programs own.",
    });
    actions.push({
      id: "multisig",
      title: "Move upgrade authority to a multisig",
      detail: "Put the authority behind a multisig (for example Squads) so one leaked or derived key can't rewrite your program, then register post-quantum backup keys for every member.",
    });
  }

  if (scan.mintAuthorityCount && scan.mintAuthorityCount > 0) {
    score -= 10;
    findings.push({
      id: "mint-authority",
      severity: "high",
      title: `Mint authority for ${scan.mintAuthorityCount} token${scan.mintAuthorityCount === 1 ? "" : "s"}`,
      detail: "This key can create new supply. Revoke the authority if it isn't needed, or move it to a multisig.",
    });
  }

  // The +15 needs both checks to have run: no upgrade authority found, and the mint-authority query answered with zero.
  if (scan.upgradeAuthorityOf !== null && programs.length === 0 && scan.mintAuthorityCount === 0) {
    score += 15;
    findings.push({
      id: "no-authority",
      severity: "good",
      title: "No program or mint authorities",
      detail: "This key can't upgrade any program or mint any token, so it isn't a supply-chain target for other users.",
    });
  } else if (programs.length === 0 && scan.mintAuthorityCount === null) {
    findings.push({
      id: "mint-unchecked",
      severity: "info",
      title: "Mint authorities not checked",
      detail: "This scan couldn't query token mints, so the +15 for holding no program or mint authorities isn't applied.",
    });
  }

  findings.push({
    id: "roadmap",
    severity: "info",
    title: "Network fix scheduled",
    detail:
      "Solana's core teams target post-quantum protection for assets on mainnet by March 31, 2027, and a quantum-resistant consensus upgrade by the end of 2027.",
  });

  if (!activePassport) {
    actions.push({
      id: "learn",
      title: "Understand the plan",
      detail: "How Solana's PQ Key Registry works, and what you do and don't need to do.",
      href: "/learn",
    });
  }

  score = clamp(score);
  const grade = gradeFor(score);
  // With a passport, a C means the key holds an upgrade authority: "no backup keys" would contradict the passport finding.
  const label =
    grade === "C" && activePassport
      ? "Program authority exposed"
      : { A: "Quantum-ready", B: "Mostly ready", C: "Exposed, no backup keys", D: "At risk", F: "High-value target", "—": "" }[grade];
  const summary = activePassport
    ? "Your key is exposed like every Solana key, but your post-quantum backup keys are committed and ready for the network's switch."
    : programs.length > 0
      ? "This key can upgrade programs other people rely on. It is exactly the kind of key an attacker would target first."
      : "Your public key is visible on-chain and you have no post-quantum backup keys yet. It takes 30 seconds to fix.";
  return { score, grade, label, summary, findings, actions };
}

function assessProgram(scan: SolanaScan): Assessment {
  const p = scan.program;
  const findings: Finding[] = [];
  if (!p) {
    return {
      score: null,
      grade: "—",
      label: "Program",
      summary: "This program uses a loader we can't inspect yet.",
      findings,
      actions: [],
    };
  }
  let score: number;
  if (p.authorityKind === "immutable") {
    score = 95;
    findings.push({ id: "immutable", severity: "good", title: "Immutable", detail: "No upgrade authority exists. Nobody, quantum or not, can change this program's code." });
  } else if (p.authorityKind === "program-controlled") {
    score = 75;
    findings.push({
      id: "pda-authority",
      severity: "low",
      title: "Upgrades need a program's approval",
      detail: "The upgrade authority is a program-derived address (typically a multisig or DAO). No single key can rewrite the code, but each signer's key still needs a post-quantum backup.",
    });
  } else {
    score = 40;
    findings.push({
      id: "single-key",
      severity: "critical",
      title: "One key can rewrite this program",
      detail: "The upgrade authority is a regular Ed25519 key. If it leaks or is derived from its public key, the attacker controls every account this program owns.",
    });
  }
  findings.push({
    id: "pq-roadmap",
    severity: "info",
    title: "Signature-checking programs need their own upgrade path",
    detail: "Programs that verify signatures themselves (for example bridges) need their own post-quantum migration, separate from wallet keys.",
  });
  const grade = gradeFor(score);
  return {
    score,
    grade,
    label: p.authorityKind === "immutable" ? "Immutable program" : p.authorityKind === "program-controlled" ? "Multisig-controlled" : "Single-key upgrades",
    summary:
      p.authorityKind === "single-key"
        ? "Anyone holding this program's upgrade key, today or after Q-Day, can replace its code."
        : p.authorityKind === "program-controlled"
          ? "Upgrades require a program-controlled authority. Make sure every signer behind it has post-quantum backup keys."
          : "This program can never be changed.",
    findings,
    actions:
      p.authorityKind === "single-key"
        ? [
            {
              id: "multisig",
              title: "Move the upgrade authority to a multisig",
              detail: "Teams can transfer program upgrade authority to a Squads multisig in minutes.",
              primary: true,
            },
          ]
        : [],
  };
}

function assessPda(scan: SolanaScan): Assessment {
  return {
    score: null,
    grade: "—",
    label: "No private key",
    summary: "This is a program-derived address. No private key exists, so there is nothing for a quantum computer to recover. It is only as safe as the program that controls it.",
    findings: [
      { id: "pda", severity: "good", title: "Program-controlled address", detail: "PDAs have no private key. Their safety depends on the owning program and its upgrade authority." },
      ...(scan.totalUsd
        ? [{ id: "value", severity: "info" as const, title: `${formatUsd(scan.totalUsd)} held`, detail: "Funds here move only when the controlling program allows it." }]
        : []),
    ],
    actions: [],
  };
}

export function assessBitcoin(scan: BitcoinScan): Assessment {
  const type = BITCOIN_TYPE_LABELS[scan.type];
  const findings: Finding[] = [];
  const actions: Action[] = [];
  const btc = scan.balanceSats / 1e8;

  if (scan.exposure === "empty" || scan.exposure === "empty-used") {
    findings.push({
      id: "empty",
      severity: "info",
      title: "No funds at this address",
      detail:
        scan.exposure === "empty-used"
          ? "This address has been used and emptied. Don't send funds to it again; reused addresses reveal their public key."
          : "This address has never received funds.",
    });
    return { score: null, grade: "—", label: "Empty address", summary: "Nothing is stored here right now.", findings, actions };
  }

  let score: number;
  if (scan.knownExposure) {
    score = 45;
    findings.push({ id: "known-exposure", severity: "high", title: "Public key is already known", detail: scan.knownExposure });
  } else if (scan.exposure === "exposed-at-rest") {
    score = 45;
    findings.push({
      id: "taproot",
      severity: "high",
      title: `${type.short} puts the public key on-chain`,
      detail:
        "Taproot outputs contain the public key itself, not a hash of it. A quantum attacker could target these coins at any time, without waiting for you to spend.",
    });
    if (scan.runes?.length) {
      findings.push({
        id: "runes",
        severity: "high",
        title: `${scan.runes.length} rune${scan.runes.length === 1 ? "" : "s"} in an exposed output`,
        detail: "Runes and ordinals live in the same UTXOs as the BTC, so they share the exposure.",
      });
    } else {
      findings.push({
        id: "runes-note",
        severity: "info",
        title: "Runes and ordinals share this exposure",
        detail: "Most runes and ordinals wallets keep assets in Taproot addresses like this one, so anything held here is exposed the same way.",
      });
    }
  } else if (scan.exposure === "revealed-by-spend") {
    score = 45;
    findings.push({
      id: "reused",
      severity: "high",
      title: "Public key revealed by a past spend",
      detail: "This address hashes its key, but you've spent from it before, which published the key. The remaining funds are exposed.",
    });
  } else {
    score = 75;
    findings.push({
      id: "hidden",
      severity: "good",
      title: "Public key hidden behind a hash",
      detail:
        "Your key stays hidden until you spend, unless the same key was published elsewhere (for example in an early pay-to-pubkey output). When you spend, send the change to a fresh address.",
    });
  }

  findings.push({
    id: "value",
    severity: "info",
    title: `${formatNumber(btc, 8)} BTC${scan.usd != null ? ` (${formatUsd(scan.usd)})` : ""}`,
    detail: `Held in a ${type.name} address with ${scan.txCount.toLocaleString("en-US")} transaction${scan.txCount === 1 ? "" : "s"}.`,
  });
  findings.push({
    id: "no-pq-output",
    severity: "info",
    title: "Bitcoin has no post-quantum output type yet",
    detail: "BIP-360 proposes one but is still a draft. Until something like it activates, the best you can do is keep keys hidden behind hashes.",
  });

  if (scan.exposure !== "hidden") {
    actions.push({
      id: "move",
      title: "Move to a fresh SegWit (bc1q) address",
      detail: "Send to a new address you've never spent from, and never reuse it. Your key stays hidden until the next spend.",
      primary: true,
    });
    if (scan.type === "p2tr") {
      actions.push({
        id: "runes",
        title: "Check before moving runes or ordinals",
        detail: "Many marketplaces only list from Taproot addresses, and not every wallet handles runes outside Taproot. Weigh that against the exposure.",
      });
    }
  }
  actions.push({
    id: "bip360",
    title: "Follow BIP-360",
    detail: "The proposal for a quantum-resistant Bitcoin output type.",
    href: "https://crypto.news/bitcoin-is-going-quantum-proof-inside-bip-360-and-the-migration/",
    external: true,
  });

  const grade = gradeFor(score);
  const label = scan.knownExposure ? "Key already public" : scan.exposure === "hidden" ? "Hidden until you spend" : "Key exposed";
  const summary =
    scan.exposure === "hidden"
      ? "Your public key isn't on-chain yet, which is as good as Bitcoin gets today. An A needs a post-quantum output type, which doesn't exist yet."
      : "Your public key is already on-chain, so a quantum attacker wouldn't need to wait for you to spend.";
  return { score: clamp(score), grade, label, summary, findings, actions };
}

export function assessEthereum(scan: EthScan, passport: PassportPublic | null): Assessment {
  const findings: Finding[] = [];
  const actions: Action[] = [];
  const value =
    scan.balanceEth > 0
      ? {
          id: "value",
          severity: "info" as const,
          title: `${formatNumber(scan.balanceEth, 6)} ETH${scan.usd != null ? ` (${formatUsd(scan.usd)})` : ""}`,
          detail: scan.kind === "contract" ? "Held by this contract." : "Controlled by this key. Tokens and NFTs held by the address share the same exposure.",
        }
      : null;

  if (scan.exposure === "contract") {
    findings.push({
      id: "contract",
      severity: "info",
      title: "Smart contract",
      detail: "No private key sits behind this address. Its safety depends on whoever can upgrade it or sign for it (owners, admins, multisig members): scan those addresses.",
    });
    if (value) findings.push(value);
    return { score: null, grade: "—", label: "Smart contract", summary: "Contracts have no key of their own. Check the keys that control this one.", findings, actions };
  }
  if (scan.exposure === "empty") {
    findings.push({ id: "empty", severity: "info", title: "No funds and no transactions", detail: "This address has never sent a transaction and holds no ETH." });
    return { score: null, grade: "—", label: "Empty address", summary: "Nothing is stored here right now.", findings, actions };
  }

  let score: number;
  if (scan.exposure === "exposed") {
    score = 40;
    findings.push({
      id: "pubkey",
      severity: "high",
      title: "Public key is on-chain",
      detail: `This account has sent ${scan.nonce.toLocaleString("en-US")} transaction${scan.nonce === 1 ? "" : "s"}. Anyone can recover the public key from any of those signatures, so a large enough quantum computer could derive the private key.`,
    });
  } else {
    score = 65;
    findings.push({
      id: "hidden",
      severity: "good",
      title: "Public key hidden behind the address",
      detail: "An Ethereum address is a hash of its public key, and this account has never sent a transaction. Your first transaction, or a message you sign for an app, reveals the key.",
    });
  }
  if (value) findings.push(value);

  const activePassport = passport && !passport.revoked ? passport : null;
  if (activePassport) {
    score += 30;
    findings.push({
      id: "passport",
      severity: "good",
      title: `Passport #${padNumber(activePassport.number)} registered`,
      detail: `Post-quantum backup keys (ML-DSA-44 + SLH-DSA-128s, key set ${activePassport.keySet}) are registered on Ethereum, ready for when post-quantum accounts arrive.`,
    });
  } else {
    findings.push({
      id: "no-passport",
      severity: "medium",
      title: passport?.revoked ? "Passport revoked" : "No post-quantum backup keys",
      detail: "Register post-quantum keys now, so they're on record before ECDSA is at risk.",
    });
    actions.push({ ...PASSPORT_ACTION, detail: "Sign one free message and add a passphrase to create post-quantum backup keys, then register them on Ethereum. Your funds never move." });
  }
  findings.push({
    id: "roadmap",
    severity: "info",
    title: "No post-quantum accounts on Ethereum yet",
    detail: "Ethereum researchers plan to move accounts to post-quantum signatures through account abstraction, but no account type or date is live yet.",
  });
  if (scan.exposure === "exposed") {
    actions.push({
      id: "fresh",
      title: "Keep savings in an address that has never sent a transaction",
      detail: "Its public key stays hidden behind the address hash. Avoid signing app messages with it too.",
    });
  }

  // Registering is itself a transaction from this account, so a passport holder is never "hidden" for long; the hidden
  // branch only shows while the scan lags the registry, and it must not tell a holder to go and register.
  const label = activePassport ? "Backup keys registered" : scan.exposure === "hidden" ? "Hidden until you transact" : "Key exposed";
  const summary = activePassport
    ? scan.exposure === "hidden"
      ? "Your post-quantum backup keys are registered and ready."
      : "Your public key is on-chain, but your post-quantum backup keys are registered and ready."
    : scan.exposure === "hidden"
      ? "Your public key isn't on-chain yet. It will be after your first transaction, so register backup keys while you can."
      : "Your public key is on-chain from past transactions, and Ethereum has no post-quantum account type yet.";
  return { score: clamp(score), grade: gradeFor(score), label, summary, findings, actions };
}
