import { describe, expect, it } from "vitest";
import {
  canonicalJson, compareHlc, eventDigest, mergeEnvelope, signEnvelope, verifyEnvelope,
  type PillarEnvelope, type UnsignedEnvelope
} from "../src/protocol";

const hex = (bytes: Uint8Array) => [...bytes].map(x => x.toString(16).padStart(2, "0")).join("");
async function signed(value: string | null, wallMs: number, nodeId: string, pair: CryptoKeyPair): Promise<PillarEnvelope> {
  const publicKeyHex = hex(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
  const base = { schema: 1 as const, cctld: "mu", key: "settings/theme", value, lineage: "01101983" as const,
    hlc: { wallMs, counter: 0, nodeId }, eventId: "", publicKeyHex };
  const eventId = await eventDigest(base as UnsignedEnvelope);
  const unsigned = { ...base, eventId };
  const signatureHex = hex(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(canonicalJson(unsigned)))));
  return { ...unsigned, signatureHex };
}
describe("KALKI signed edge protocol", () => {
  it("compares HLC tuple numerically, never lexicographically", () => {
    expect(compareHlc({wallMs: 9, counter: 20, nodeId:"a"}, {wallMs:10, counter:0, nodeId:"a"})).toBeLessThan(0);
  });
  it("converges under either merge order and resolves tombstones deterministically", () => {
    const a = { schema:1, cctld:"mu", key:"k", value:"a", lineage:"01101983", hlc:{wallMs:10,counter:0,nodeId:"a"}, eventId:"a", publicKeyHex:"", signatureHex:"" } as PillarEnvelope;
    const b = { ...a, value:null, hlc:{wallMs:11,counter:0,nodeId:"b"}, eventId:"b" };
    expect(mergeEnvelope(a,b)).toEqual(mergeEnvelope(b,a));
    expect(mergeEnvelope(a,b).value).toBeNull();
  });
  it("creates an envelope using the local operator key and verifies it", async () => {
    const pair = await crypto.subtle.generateKey({ name:"Ed25519" }, true, ["sign","verify"]);
    const publicKeyRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    const event = await signEnvelope({
      cctld: "mu", key: "settings/theme", value: "dark",
      hlc: { wallMs: Date.now(), counter: 0, nodeId: "node-signing" }
    }, pair.privateKey, publicKeyRaw);
    expect(await verifyEnvelope(event, { "node-signing": event.publicKeyHex })).toBe(true);
  });
  it("verifies Ed25519 signature and content-bound event id", async () => {
    const pair = await crypto.subtle.generateKey({ name:"Ed25519" }, true, ["sign","verify"]);
    const event = await signed("hello", 100, "node-a", pair);
    expect(await verifyEnvelope(event, { "node-a": event.publicKeyHex })).toBe(true);
    expect(await verifyEnvelope({ ...event, value:"tampered" }, { "node-a": event.publicKeyHex })).toBe(false);
  });
  it("rejects malformed untrusted JSON without throwing", async () => {
    expect(await verifyEnvelope({ hlc: null } as unknown as PillarEnvelope, {})).toBe(false);
  });
  it("rejects signed events with far-future HLC timestamps", async () => {
    const pair = await crypto.subtle.generateKey({ name:"Ed25519" }, true, ["sign","verify"]);
    const event = await signed("hello", Date.now() + 10 * 60 * 1000, "node-a", pair);
    expect(await verifyEnvelope(event, { "node-a": event.publicKeyHex })).toBe(false);
  });
  it("rejects non-string HLC node identifiers", async () => {
    const pair = await crypto.subtle.generateKey({ name:"Ed25519" }, true, ["sign","verify"]);
    const event = await signed("hello", 100, "node-a", pair);
    const malformed = { ...event, hlc: { ...event.hlc, nodeId: 7 } } as unknown as PillarEnvelope;
    expect(await verifyEnvelope(malformed, { "node-a": event.publicKeyHex })).toBe(false);
  });
  it("rejects untrusted node identity", async () => {
    const pair = await crypto.subtle.generateKey({ name:"Ed25519" }, true, ["sign","verify"]);
    const event = await signed("hello", 100, "node-a", pair);
    expect(await verifyEnvelope(event, {})).toBe(false);
  });
});
