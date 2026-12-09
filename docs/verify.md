# Verify a passport

Everything a passport claims can be checked with this repository and public chain data, without trusting the website.

```bash
git clone https://github.com/QuantumPassport/quantum-passport.git
cd quantum-passport
npm install
```

## 1. Check the registry

Read a chain's registry straight from its beacon's public history:

```bash
npm run qpass -- registry sol      # or eth, btc
npm run qpass -- passport <address>
```

`qpass` lists every transaction that references the beacon, checks each one with the rules in [specification.md §8](specification.md#8-registry-rules), and numbers passports in chain order. Add `--json` for machine-readable output, and `--rpc`, `--blockscout` or `--esplora` to use your own endpoints instead of the public defaults.

## 2. Check the beacons

```bash
npm run qpass -- beacons
```

This re-derives the three beacon addresses from their published seeds and shows why nobody holds their keys.

## 3. Check that your keys match your passport

This recreates your post-quantum keys on your machine from your wallet's signature and compares them with the commitment on-chain.

> [!WARNING]
> The derivation signature is a secret: on Solana in standard mode it is the only secret behind your keys. Do this only on your own computer, and never paste the signature into a website or share it.

**Print the message** your wallet signs:

```bash
npm run qpass -- message <wallet> --key-set 1
```

**Sign it with your wallet.** The message uses LF line breaks and must be signed exactly. These snippets build it the same way; paste the output of `qpass message` between the backticks. Run them in your browser's developer console on any page, with the wallet extension installed.

Phantom (Solana):

```js
const text = `paste the message here`;
await window.phantom.solana.connect();
const { signature } = await window.phantom.solana.signMessage(new TextEncoder().encode(text), "utf8");
console.log([...signature].map((b) => b.toString(16).padStart(2, "0")).join(""));
```

MetaMask, Rabby or any EIP-1193 wallet (Ethereum):

```js
const text = `paste the message here`;
const [account] = await ethereum.request({ method: "eth_requestAccounts" });
const hex = "0x" + [...new TextEncoder().encode(text)].map((b) => b.toString(16).padStart(2, "0")).join("");
console.log(await ethereum.request({ method: "personal_sign", params: [hex, account] }));
```

Bitcoin: use your wallet's **Sign message** feature for the address that holds the passport (Sparrow, Electrum and UniSat all offer it) and copy the base64 signature. If your wallet changes line breaks when you paste, `qpass` will report that the signature does not verify rather than produce wrong keys.

**Recreate and compare**:

```bash
# Solana
npm run qpass -- derive <wallet> --signature <signature> --check

# Ethereum and Bitcoin: the passphrase is read from the environment, never from the command line
export QPASS_PASSPHRASE='XXXX-XXXX-XXXX-XXXX-XXXX'     # PowerShell: $env:QPASS_PASSPHRASE = '...'
npm run qpass -- derive <wallet> --signature <signature> --check
```

Solana passports issued in hardened mode add `--hardened` and also read `QPASS_PASSPHRASE`. Sign twice and pass the second signature with `--signature2` to repeat the app's determinism check.

`qpass` checks that the signature was made by the wallet, recreates both key pairs, test-signs with ML-DSA-44, then reads the registry. **MATCH** means the keys recreated by this open-source code are exactly the keys your passport committed to on-chain. Exit codes: `0` match, `2` no passport for this wallet, `3` the commitment differs (usually a different key set or passphrase).

## 4. Check the derivation itself

```bash
npm test
```

The suite recomputes [`test-vectors/v1.json`](../test-vectors/v1.json), which records every intermediate value for five published test wallets. An independent implementation of [the specification](specification.md) should reproduce the same vectors.
