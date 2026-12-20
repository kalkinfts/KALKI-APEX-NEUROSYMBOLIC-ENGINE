import test from "node:test";
import assert from "node:assert/strict";
import { SovereignRepoLightClient } from "../src/light_client.js";
const OLD = "a".repeat(64), NEXT = "b".repeat(64);
const envelope = (overrides = {}) => ({
  protocol: "kalki.zk-transition.v1", previous_root: OLD, new_root: NEXT,
  invariant_set_hash: "1".repeat(64), verifying_key_hash: "2".repeat(64),
  proof_b64: Buffer.from("proof").toString("base64"),
  public_values_b64: Buffer.from("journal").toString("base64"), ...overrides,
});
test("advances only after injected verifier accepts", async () => {
  const client = new SovereignRepoLightClient({genesisRoot: OLD,
    verifyProof: async ({proof}) => Buffer.from(proof).toString() === "proof"});
  assert.equal(await client.accept(envelope()), NEXT);
  assert.equal(client.head, NEXT);
});
test("fails closed without verifier", async () => {
  const client = new SovereignRepoLightClient({genesisRoot: OLD});
  await assert.rejects(client.accept(envelope()), /no production zkVM verifier/);
  assert.equal(client.head, OLD);
});
test("rejects fork without advancing", async () => {
  const client = new SovereignRepoLightClient({genesisRoot: OLD, verifyProof: async () => true});
  await assert.rejects(client.accept(envelope({previous_root: "c".repeat(64)})), /fork or stale/);
  assert.equal(client.head, OLD);
});
test("rejects invalid proof without advancing", async () => {
  const client = new SovereignRepoLightClient({genesisRoot: OLD, verifyProof: async () => false});
  await assert.rejects(client.accept(envelope()), /zkVM proof rejected/);
  assert.equal(client.head, OLD);
});
test("rejects malformed roots", async () => {
  const client = new SovereignRepoLightClient({genesisRoot: OLD, verifyProof: async () => true});
  await assert.rejects(client.accept(envelope({new_root: "xyz"})), /invalid new_root/);
});
