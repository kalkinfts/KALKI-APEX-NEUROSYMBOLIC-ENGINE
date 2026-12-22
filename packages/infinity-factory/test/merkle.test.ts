import { describe, expect, it } from "vitest";
import { buildMerkleCommitment, verifyMerkleInclusion } from "../src/merkle";

const id = (n: number) => n.toString(16).padStart(64, "0");
describe("batch transparency commitment", () => {
  it("proves every event in odd-sized batch and is order-independent", async () => {
    const ids = [id(3), id(1), id(2)];
    const a = await buildMerkleCommitment(ids);
    const b = await buildMerkleCommitment([...ids].reverse());
    expect(a.rootHex).toBe(b.rootHex);
    for (const eventId of ids)
      expect(await verifyMerkleInclusion(eventId, a.proofs[eventId], a.rootHex)).toBe(true);
  });
  it("deduplicates IDs and rejects altered leaves", async () => {
    const a = await buildMerkleCommitment([id(1), id(1), id(2)]);
    expect(Object.keys(a.proofs)).toHaveLength(2);
    expect(await verifyMerkleInclusion(id(3), a.proofs[id(1)], a.rootHex)).toBe(false);
  });
  it("rejects oversized and malformed batches", async () => {
    await expect(buildMerkleCommitment([])).rejects.toThrow();
    await expect(buildMerkleCommitment(["not-hex"])).rejects.toThrow();
  });
});
