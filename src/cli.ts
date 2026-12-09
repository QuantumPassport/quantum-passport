#!/usr/bin/env node
/**
 * qpass: check Quantum Passport from public data and open-source code, without trusting the website.
 * Everything runs locally. Only the registry commands make network requests, and only to public chain endpoints.
 */
import { parseArgs } from "node:util";
import { sha256 } from "@noble/hashes/sha2.js";
import { PublicKey } from "@solana/web3.js";
import { BTC_REGISTRY_BEACON, deriveBtcBeacon } from "./bitcoin/beacon.js";
import { CHAINS, type ChainId, isChainId } from "./chains.js";
import { chainOfAddress } from "./detect.js";
import { fromBase58, toHex } from "./encoding.js";
import { deriveEthBeacon, ETH_REGISTRY_BEACON } from "./ethereum/beacon.js";
import { formatDateTime, padNumber } from "./format.js";
import { commitMemo, fingerprint, parseMemo, passportCommitment } from "./pq/commitment.js";
import {
  derivationMessageFor,
  deriveMasterFromEcdsaSignature,
  deriveMasterFromSignature,
  generatePassportKeys,
  signProofOfPossession,
  verifyProofOfPossession,
} from "./pq/derive.js";
import { SCHEMES } from "./pq/schemes.js";
import type { ChainRegistrySnapshot, PassportEntry } from "./registry/aggregate.js";
import { getBtcRegistrySnapshot } from "./registry/bitcoin.js";
import { getEthRegistrySnapshot } from "./registry/ethereum.js";
import { getSolanaRegistrySnapshot } from "./registry/solana.js";
import { decodeSignatureText, derivationInput, signaturesMatch, verifyDerivationSignature } from "./signatures.js";
import { PROGRAM_IDS, REGISTRY_BEACON, REGISTRY_BEACON_SEEDS } from "./solana/constants.js";

const HELP = `qpass: verify Quantum Passport from public data

Usage
  qpass message <wallet> [--chain sol|eth|btc] [--key-set N]
      Print the exact message a wallet signs to create its post-quantum keys.

  qpass derive <wallet> --signature <sig> [--signature2 <sig>] [--chain ..] [--key-set N] [--hardened] [--check]
      Recreate the post-quantum public keys and the 32-byte commitment from a wallet signature, on this machine.
      Ethereum and Bitcoin (and Solana with --hardened) also need the passphrase, read from the QPASS_PASSPHRASE
      environment variable so it never appears in your shell history. --check compares the result with the
      commitment registered on-chain.

  qpass registry <sol|eth|btc> [--json]
      Read a chain's passport registry from public chain data and number every passport.

  qpass passport <address> [--json]
      Look up the passport held by one address. The chain is detected from the address.

  qpass beacons
      Re-derive the three registry beacon addresses and show why nobody holds their keys.

  qpass memo <text>
      Parse a registry memo such as "QPASS1|commit|ks1|<root>".

Endpoints (all keyless public defaults, override for heavier use)
  --rpc <url>        Solana JSON-RPC            default https://api.mainnet-beta.solana.com
  --blockscout <url> Ethereum Blockscout API v2 default https://eth.blockscout.com/api/v2
  --esplora <url>    Bitcoin Esplora API        default https://blockstream.info/api, then mempool.space

Secrets: the signature and passphrase stay on this machine. qpass never prints a secret key or the master secret.`;

const { values: flags, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    chain: { type: "string" },
    "key-set": { type: "string", default: "1" },
    signature: { type: "string" },
    signature2: { type: "string" },
    hardened: { type: "boolean", default: false },
    check: { type: "boolean", default: false },
    json: { type: "boolean", default: false },
    rpc: { type: "string" },
    blockscout: { type: "string" },
    esplora: { type: "string" },
    help: { type: "boolean", short: "h", default: false },
  },
});

const out = (line = "") => process.stdout.write(`${line}\n`);
const row = (label: string, value: string) => out(`  ${label.padEnd(19)}${value}`);
const ok = (text: string) => `${text} ✓`;

function fail(message: string): never {
  process.stderr.write(`qpass: ${message}\n`);
  process.exit(1);
}

function keySetFlag(): number {
  const keySet = Number(flags["key-set"]);
  if (!Number.isInteger(keySet) || keySet < 1 || keySet > 999) fail("--key-set must be a whole number from 1 to 999");
  return keySet;
}

function chainFor(address: string): ChainId {
  if (flags.chain !== undefined) {
    if (!isChainId(flags.chain)) fail("--chain must be sol, eth or btc");
    return flags.chain;
  }
  const detected = chainOfAddress(address);
  if (!detected) fail(`can't tell which chain "${address}" belongs to: pass --chain sol, eth or btc`);
  return detected;
}

function readRegistry(chain: ChainId): Promise<ChainRegistrySnapshot<ChainId>> {
  if (chain === "sol") return getSolanaRegistrySnapshot({ rpcUrl: flags.rpc });
  if (chain === "eth") return getEthRegistrySnapshot({ blockscoutApi: flags.blockscout });
  return getBtcRegistrySnapshot({ esploraUrls: flags.esplora ? [flags.esplora] : undefined });
}

function sameWallet(chain: ChainId, a: string, b: string) {
  const norm = (v: string) => (chain === "eth" || /^bc1/i.test(v) ? v.trim().toLowerCase() : v.trim());
  return norm(a) === norm(b);
}

function printEntry(entry: PassportEntry) {
  row("Passport", `#${padNumber(entry.number)}${entry.revoked ? "  (revoked)" : ""}`);
  row("Wallet", entry.wallet);
  row("Key set", String(entry.keySet));
  row("Commitment", entry.root);
  row("Fingerprint", fingerprint(fromBase58(entry.root)));
  row("Commits", String(entry.commits));
  row("First issued", `${formatDateTime(entry.firstBlockTime)}  tx ${entry.firstSignature}`);
  if (entry.commits > 1) row("Latest", `${formatDateTime(entry.blockTime)}  tx ${entry.signature}`);
}

async function cmdMessage() {
  const wallet = positionals[1] ?? fail("usage: qpass message <wallet>");
  out(derivationMessageFor(chainFor(wallet), wallet, keySetFlag()));
}

async function cmdDerive() {
  const wallet = positionals[1] ?? fail("usage: qpass derive <wallet> --signature <sig>");
  const chain = chainFor(wallet);
  const keySet = keySetFlag();
  if (!flags.signature) fail("--signature is required (the wallet's signature over `qpass message <wallet>`)");
  const message = derivationMessageFor(chain, wallet, keySet);
  const raw = decodeSignatureText(chain, flags.signature);

  out(`Quantum Passport key derivation (runs on this machine, nothing is sent)`);
  row("Chain", CHAINS[chain].name);
  row("Wallet", wallet);
  row("Key set", String(keySet));

  const verified = verifyDerivationSignature(chain, message, raw, wallet);
  if (verified === false) fail("the signature doesn't verify for this wallet and message (check --chain and --key-set)");
  row("Signature", verified ? ok("signed by this wallet") : "format can't be checked offline (BIP-322); continuing");

  if (flags.signature2) {
    const second = decodeSignatureText(chain, flags.signature2);
    if (!signaturesMatch(raw, second)) fail("the two signatures differ: this wallet doesn't sign deterministically, so it can't recreate keys");
    row("Determinism", ok("both signatures are identical"));
  }

  const input = derivationInput(chain, raw);
  const passphrase = process.env.QPASS_PASSPHRASE;
  let master: Uint8Array;
  if (chain === "sol") {
    if (flags.hardened && !passphrase) fail("--hardened needs the passphrase in QPASS_PASSPHRASE");
    master = await deriveMasterFromSignature({ signature: input, wallet, keySet, passphrase: flags.hardened ? passphrase : undefined });
    row("Mode", flags.hardened ? "hardened (signature + passphrase)" : "standard (signature only)");
  } else {
    if (!passphrase) fail(`${CHAINS[chain].name} keys need the passphrase: set QPASS_PASSPHRASE first`);
    master = await deriveMasterFromEcdsaSignature({ chain, rs: input, wallet, keySet, passphrase });
    row("Mode", "signature + passphrase");
  }

  const keys = await generatePassportKeys(master, keySet);
  master.fill(0);
  for (const scheme of SCHEMES) {
    const pk = keys[scheme.key].publicKey;
    row(scheme.name, `${scheme.standard} public key, ${pk.length.toLocaleString("en-US")} bytes, sha256 ${toHex(sha256(pk)).slice(0, 16)}…`);
  }
  const commitment = passportCommitment(keys);
  row("Commitment", commitment.rootB58);
  row("Fingerprint", fingerprint(commitment.root));
  row("Memo", commitMemo(commitment.rootB58, keySet));

  const pop = await signProofOfPossession(keys, wallet, commitment.rootB58);
  const popOk = await verifyProofOfPossession(keys.mldsa44.publicKey, pop, wallet, commitment.rootB58);
  row("Test-sign", popOk ? ok(`ML-DSA-44 signature (${pop.length.toLocaleString("en-US")} bytes) verified`) : "ML-DSA-44 test signature FAILED");
  keys.mldsa44.secretKey.fill(0);
  keys.slhdsa128s.secretKey.fill(0);

  if (flags.check) {
    out();
    out(`Reading the ${CHAINS[chain].name} registry…`);
    const snapshot = await readRegistry(chain);
    const entry = snapshot.entries.find((e) => sameWallet(chain, e.wallet, wallet));
    if (!entry) {
      out(`  No passport is registered for this wallet on ${CHAINS[chain].name}.`);
      process.exitCode = 2;
      return;
    }
    printEntry(entry);
    const match = entry.root === commitment.rootB58 && entry.keySet === keySet;
    out();
    if (match) out(`  MATCH: the keys recreated here are the keys this passport committed to on-chain.`);
    else {
      out(`  NO MATCH: the on-chain commitment differs (key set on-chain: ${entry.keySet}). Check the key set and passphrase.`);
      process.exitCode = 3;
    }
  }
}

async function cmdRegistry() {
  const chain = positionals[1];
  if (!isChainId(chain)) fail("usage: qpass registry <sol|eth|btc>");
  const snapshot = await readRegistry(chain);
  if (flags.json) return out(JSON.stringify(snapshot, null, 2));
  out(`Quantum Passport registry on ${CHAINS[chain].name}`);
  row("Beacon", snapshot.beacon);
  row("Passports", `${snapshot.total} (${snapshot.active} active)`);
  if (snapshot.truncated) out("  Note: history was longer than the pages read; numbers past that point aren't shown.");
  for (const entry of snapshot.entries) {
    out(`  #${padNumber(entry.number)}  ${entry.wallet}  ks${entry.keySet}  ${entry.root}${entry.revoked ? "  revoked" : ""}`);
  }
}

async function cmdPassport() {
  const address = positionals[1] ?? fail("usage: qpass passport <address>");
  const chain = chainFor(address);
  const snapshot = await readRegistry(chain);
  const entry = snapshot.entries.find((e) => sameWallet(chain, e.wallet, address));
  if (flags.json) return out(JSON.stringify(entry ?? null, null, 2));
  if (!entry) {
    out(`No passport is registered for ${address} on ${CHAINS[chain].name}.`);
    process.exitCode = 2;
    return;
  }
  out(`Quantum Passport on ${CHAINS[chain].name}`);
  printEntry(entry);
}

function cmdBeacons() {
  const [pda] = PublicKey.findProgramAddressSync(
    REGISTRY_BEACON_SEEDS.map((s) => new TextEncoder().encode(s)),
    new PublicKey(PROGRAM_IDS.memo),
  );
  const solOk = pda.toBase58() === REGISTRY_BEACON && !PublicKey.isOnCurve(pda.toBytes());
  const ethOk = deriveEthBeacon() === ETH_REGISTRY_BEACON;
  const btcOk = deriveBtcBeacon() === BTC_REGISTRY_BEACON;
  out("Registry beacons: every commitment references one of these, so each registry is one public address history.");
  out();
  out(`Solana    ${REGISTRY_BEACON}`);
  out(`          Program-derived address of the SPL Memo program, seeds ${REGISTRY_BEACON_SEEDS.map((s) => `"${s}"`).join(", ")}.`);
  out(`          Off the Ed25519 curve, so no private key exists.  ${solOk ? ok("re-derived") : "MISMATCH"}`);
  out();
  out(`Ethereum  ${ETH_REGISTRY_BEACON}`);
  out(`          Last 20 bytes of keccak256("quantum-passport/registry/v1"): a hash of a public string, not of a key.`);
  out(`          Controlling it would take a 2^160 search.  ${ethOk ? ok("re-derived") : "MISMATCH"}`);
  out();
  out(`Bitcoin   ${BTC_REGISTRY_BEACON}`);
  out(`          P2WSH of the script OP_RETURN "quantum-passport/registry/v1". Spending it means running that script,`);
  out(`          which fails at once, so the 546 sats each registration sends there can never move.  ${btcOk ? ok("re-derived") : "MISMATCH"}`);
  if (!solOk || !ethOk || !btcOk) process.exitCode = 1;
}

function cmdMemo() {
  const text = positionals.slice(1).join(" ");
  const memo = parseMemo(text);
  if (!memo) fail("not a Quantum Passport memo");
  out(JSON.stringify(memo, null, 2));
}

const COMMANDS: Record<string, () => unknown> = {
  message: cmdMessage,
  derive: cmdDerive,
  registry: cmdRegistry,
  passport: cmdPassport,
  beacons: cmdBeacons,
  memo: cmdMemo,
};

const command = positionals[0];
if (flags.help || !command) out(HELP);
else if (!COMMANDS[command]) fail(`unknown command "${command}" (run qpass --help)`);
else {
  try {
    await COMMANDS[command]();
  } catch (error) {
    fail((error as Error).message);
  }
}
