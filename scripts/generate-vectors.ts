/**
 * Regenerate test-vectors/v1.json from the current code: `npx tsx scripts/generate-vectors.ts`.
 * The vectors are frozen: if this output ever differs from the committed file, the derivation has changed and
 * every existing passport's keys would change with it. That must ship as a new derivation version, never as an edit.
 */
import { writeFileSync } from "node:fs";
import { computeVector, VECTOR_INPUTS } from "../src/vectors/compute.js";

const vectors = [];
for (const input of VECTOR_INPUTS) vectors.push(await computeVector(input));
const file = {
  version: 1,
  description:
    "Quantum Passport derivation v1 known-answer vectors. Test wallets only: their secret keys are published here, never use them for anything real.",
  vectors,
};
writeFileSync(new URL("../test-vectors/v1.json", import.meta.url), `${JSON.stringify(file, null, 2)}\n`);
console.log(`Wrote ${vectors.length} vectors to test-vectors/v1.json`);
