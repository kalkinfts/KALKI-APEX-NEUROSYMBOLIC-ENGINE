export const LINEAGE = "01101983" as const;
export const MAX_VALUE_BYTES = 16 * 1024;
export const MAX_BATCH_EVENTS = 128;
export const MAX_FUTURE_CLOCK_SKEW_MS = 5 * 60 * 1000;

export interface Hlc { wallMs: number; counter: number; nodeId: string }
export interface PillarEnvelope {
  schema: 1;
  cctld: string;
  key: string;
  value: string | null;
  lineage: typeof LINEAGE;
  hlc: Hlc;
  eventId: string;
  publicKeyHex: string;
  signatureHex: string;
}
export interface UnsignedEnvelope extends Omit<PillarEnvelope, "signatureHex"> {}

const encoder = new TextEncoder();
const HEX = /^[0-9a-f]+$/;

function canonical(value: unknown): string {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    const encoded = JSON.stringify(value);
    if (encoded === undefined) throw new Error("unsupported canonical primitive");
    return encoded;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("non-finite number");
    const encoded = JSON.stringify(value);
    if (encoded === undefined) throw new Error("unsupported canonical number");
    return encoded;
  }
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record).sort().map(k => `${JSON.stringify(k)}:${canonical(record[k])}`).join(",")}}`;
  }
  throw new Error("unsupported canonical JSON value");
}
export function canonicalJson(value: unknown): string { return canonical(value); }

export function validCctld(value: string): boolean { return /^[a-z]{2,3}$/.test(value); }
export function validHlc(value: Hlc): boolean {
  return value !== null && typeof value === "object" &&
    Number.isSafeInteger(value.wallMs) && value.wallMs >= 0 &&
    Number.isSafeInteger(value.counter) && value.counter >= 0 &&
    typeof value.nodeId === "string" && /^[a-zA-Z0-9._-]{1,64}$/.test(value.nodeId);
}
function compareAscii(a: string, b: string): number { return a < b ? -1 : a > b ? 1 : 0; }
export function compareHlc(a: Hlc, b: Hlc): number {
  return a.wallMs - b.wallMs || a.counter - b.counter || compareAscii(a.nodeId, b.nodeId);
}
export function compareEnvelope(a: PillarEnvelope, b: PillarEnvelope): number {
  return compareHlc(a.hlc, b.hlc) || compareAscii(a.eventId, b.eventId);
}
export function mergeEnvelope(a: PillarEnvelope, b: PillarEnvelope): PillarEnvelope {
  if (a.cctld !== b.cctld || a.key !== b.key) throw new Error("CRDT key scope mismatch");
  return compareEnvelope(a, b) >= 0 ? a : b;
}
function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}
export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(bytes));
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
}
export async function eventDigest(event: UnsignedEnvelope): Promise<string> {
  const { eventId: _eventId, ...content } = event;
  return sha256Hex(encoder.encode(canonicalJson(content)));
}
export interface PillarDraft {
  cctld: string;
  key: string;
  value: string | null;
  hlc: Hlc;
}
function toHex(bytes: Uint8Array): string {
  return [...bytes].map(value => value.toString(16).padStart(2, "0")).join("");
}
/** Sign locally with an operator-held Ed25519 private key; the Worker never receives it. */
export async function signEnvelope(
  draft: PillarDraft,
  privateKey: CryptoKey,
  publicKeyRaw: Uint8Array
): Promise<PillarEnvelope> {
  if (publicKeyRaw.byteLength !== 32 || !validCctld(draft.cctld) ||
      typeof draft.key !== "string" || draft.key.length < 1 || draft.key.length > 256 ||
      !(typeof draft.value === "string" || draft.value === null) || !validHlc(draft.hlc))
    throw new Error("invalid pillar event draft");
  const base: UnsignedEnvelope = {
    schema: 1,
    cctld: draft.cctld,
    key: draft.key,
    value: draft.value,
    lineage: LINEAGE,
    hlc: draft.hlc,
    eventId: "",
    publicKeyHex: toHex(publicKeyRaw)
  };
  const eventId = await eventDigest(base);
  const unsigned = { ...base, eventId };
  const signature = await crypto.subtle.sign(
    { name: "Ed25519" },
    privateKey,
    toArrayBuffer(encoder.encode(canonicalJson(unsigned)))
  );
  return { ...unsigned, signatureHex: toHex(new Uint8Array(signature)) };
}
export function isHex(value: string, bytes: number): boolean {
  return value.length === bytes * 2 && HEX.test(value);
}
export async function verifyEnvelope(event: PillarEnvelope, trustedKeys: Record<string, string>): Promise<boolean> {
  try {
    if (!event || typeof event !== "object" || event.schema !== 1 || event.lineage !== LINEAGE ||
        typeof event.cctld !== "string" || !validCctld(event.cctld) ||
        typeof event.key !== "string" || event.key.length < 1 || event.key.length > 256 ||
        !(typeof event.value === "string" || event.value === null) ||
        !event.hlc || typeof event.hlc !== "object" || !validHlc(event.hlc) ||
        event.hlc.wallMs > Date.now() + MAX_FUTURE_CLOCK_SKEW_MS ||
        typeof event.eventId !== "string" || !isHex(event.eventId, 32) ||
        typeof event.publicKeyHex !== "string" || !isHex(event.publicKeyHex, 32) ||
        typeof event.signatureHex !== "string" || !isHex(event.signatureHex, 64) ||
        encoder.encode(event.value ?? "").length > MAX_VALUE_BYTES) return false;
    if (typeof trustedKeys[event.hlc.nodeId] !== "string" ||
        trustedKeys[event.hlc.nodeId].toLowerCase() !== event.publicKeyHex) return false;
    const unsigned: UnsignedEnvelope = {
      schema: event.schema, cctld: event.cctld, key: event.key, value: event.value,
      lineage: event.lineage, hlc: event.hlc, eventId: event.eventId, publicKeyHex: event.publicKeyHex
    };
    if (await eventDigest(unsigned) !== event.eventId) return false;
    const key = await crypto.subtle.importKey("raw", toArrayBuffer(fromHex(event.publicKeyHex)), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, toArrayBuffer(fromHex(event.signatureHex)), toArrayBuffer(encoder.encode(canonicalJson(unsigned))));
  } catch {
    return false;
  }
}
function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
