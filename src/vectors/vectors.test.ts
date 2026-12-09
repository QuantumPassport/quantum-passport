import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { fromBase64, fromHex } from "../encoding.js";
import { verifyDerivationSignature } from "../signatures.js";
import { computeVector, type Vector, VECTOR_INPUTS } from "./compute.js";

const frozen: { version: number; vectors: Vector[] } = JSON.parse(readFileSync(new URL("../../test-vectors/v1.json", import.meta.url), "utf8"));

describe("known-answer vectors (test-vectors/v1.json)", () => {
  it("covers every input", () => {
    expect(frozen.version).toBe(1);
    expect(frozen.vectors.map((v) => v.name)).toEqual(VECTOR_INPUTS.map((v) => v.name));
  });

  for (const input of VECTOR_INPUTS) {
    it(`${input.name}: every intermediate value matches the frozen vector`, async () => {
      const expected = frozen.vectors.find((v) => v.name === input.name)!;
      expect(await computeVector(input)).toEqual(expected);
    });

    it(`${input.name}: the recorded signature verifies for the recorded wallet`, () => {
      const v = frozen.vectors.find((x) => x.name === input.name)!;
      const raw = v.chain === "btc" ? fromBase64(v.signature) : fromHex(v.signature);
      expect(verifyDerivationSignature(v.chain, v.message, raw, v.wallet)).toBe(true);
    });
  }
});
