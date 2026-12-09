/**
 * Post-quantum signature schemes in a v1 passport.
 *
 * Both are final NIST standards whose key generation is fully specified from a seed,
 * so the same seed always yields the same key in any conforming implementation.
 * Falcon-512 (FN-DSA, FIPS 206) is reserved as scheme 3 and will be added once its
 * standard is final and seeded key generation is reproducible across implementations.
 */
export const SCHEMES = [
  {
    id: 1,
    key: "mldsa44",
    name: "ML-DSA-44",
    standard: "FIPS 204",
    family: "Module lattice",
    publicKeyBytes: 1312,
    signatureBytes: 2420,
    seedBytes: 32,
  },
  {
    id: 2,
    key: "slhdsa128s",
    name: "SLH-DSA-SHA2-128s",
    standard: "FIPS 205",
    family: "Stateless hash-based",
    publicKeyBytes: 32,
    signatureBytes: 7856,
    seedBytes: 48,
  },
] as const;

export type SchemeKey = (typeof SCHEMES)[number]["key"];

export const RESERVED_SCHEMES = [{ id: 3, name: "Falcon-512 (FN-DSA)", standard: "FIPS 206 (pending)" }] as const;

export function schemeById(id: number) {
  return SCHEMES.find((s) => s.id === id);
}
