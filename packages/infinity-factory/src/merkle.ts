import { sha256Hex } from "./protocol";

const encoder = new TextEncoder();
export interface MerkleStep { siblingHex: string; siblingOnLeft: boolean }
export interface MerkleCommitment { rootHex: string; proofs: Record<string, MerkleStep[]> }

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a); out.set(b, a.length); return out;
}
async function leaf(eventId: string): Promise<string> {
  return sha256Hex(concat(new Uint8Array([0]), fromHex(eventId)));
}
async function parent(left: string, right: string): Promise<string> {
  return sha256Hex(concat(new Uint8Array([1]), concat(fromHex(left), fromHex(right))));
}

/** Deterministic batch commitment: unique event IDs sorted by lowercase hex. */
export async function buildMerkleCommitment(eventIds: string[]): Promise<MerkleCommitment> {
  if (eventIds.length < 1 || eventIds.length > 128 || eventIds.some(id => !/^[0-9a-f]{64}$/.test(id)))
    throw new Error("invalid Merkle event ID batch");
  const ids = [...new Set(eventIds)].sort();
  const levels: string[][] = [await Promise.all(ids.map(leaf))];
  while (levels[levels.length - 1].length > 1) {
    const current = levels[levels.length - 1];
    const next: string[] = [];
    for (let i = 0; i < current.length; i += 2)
      next.push(await parent(current[i], current[i + 1] ?? current[i]));
    levels.push(next);
  }
  const proofs: Record<string, MerkleStep[]> = {};
  ids.forEach((id, index) => {
    let cursor = index;
    const proof: MerkleStep[] = [];
    for (let level = 0; level < levels.length - 1; level++) {
      const row = levels[level];
      const siblingIndex = cursor ^ 1;
      proof.push({ siblingHex: row[siblingIndex] ?? row[cursor], siblingOnLeft: siblingIndex < cursor });
      cursor = Math.floor(cursor / 2);
    }
    proofs[id] = proof;
  });
  return { rootHex: levels[levels.length - 1][0], proofs };
}
export async function verifyMerkleInclusion(eventId: string, proof: MerkleStep[], expectedRoot: string): Promise<boolean> {
  if (!/^[0-9a-f]{64}$/.test(eventId) || !/^[0-9a-f]{64}$/.test(expectedRoot) || proof.length > 7) return false;
  try {
    let hash = await leaf(eventId);
    for (const step of proof) {
      if (!/^[0-9a-f]{64}$/.test(step.siblingHex)) return false;
      hash = step.siblingOnLeft
        ? await parent(step.siblingHex, hash)
        : await parent(hash, step.siblingHex);
    }
    return hash === expectedRoot;
  } catch { return false; }
}
