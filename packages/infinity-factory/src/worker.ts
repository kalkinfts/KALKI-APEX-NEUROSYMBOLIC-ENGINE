import { MAX_BATCH_EVENTS, LINEAGE, mergeEnvelope, verifyEnvelope, type PillarEnvelope } from "./protocol";

export interface Env {
  PILLAR_STATE: DurableObjectNamespace<PillarState>;
  LINEAGE: string;
  PILOT_CCTLD: string;
  MAX_BATCH_EVENTS: string;
  TRUSTED_NODE_KEYS: string;
}
export class PillarState implements DurableObject {
  constructor(private readonly state: DurableObjectState) {}
  async fetch(request: Request): Promise<Response> {
    if (request.method === "GET") {
      const prefix = new URL(request.url).searchParams.get("key");
      const rows = await this.state.storage.list<PillarEnvelope>({ prefix: prefix ?? "state:", limit: 500 });
      return Response.json({ items: [...rows.values()] });
    }
    if (request.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
    const body = await request.json() as { events?: PillarEnvelope[] };
    if (!Array.isArray(body.events) || body.events.length < 1 || body.events.length > MAX_BATCH_EVENTS)
      return Response.json({ error: "invalid batch size" }, { status: 400 });
    const accepted: string[] = [];
    const duplicates: string[] = [];
    await this.state.storage.transaction(async tx => {
      for (const event of body.events!) {
        const eventKey = `event:${event.eventId}`;
        const priorEvent = await tx.get<PillarEnvelope>(eventKey);
        if (priorEvent) {
          duplicates.push(event.eventId);
          continue;
        }
        const stateKey = `state:${event.cctld}:${event.key}`;
        const current = await tx.get<PillarEnvelope>(stateKey);
        const next = current ? mergeEnvelope(current, event) : event;
        await tx.put(stateKey, next);
        await tx.put(eventKey, event);
        accepted.push(event.eventId);
      }
    });
    return Response.json({ accepted, duplicates, count: accepted.length });
  }
}
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (env.LINEAGE !== LINEAGE) return Response.json({ error: "lineage mismatch" }, { status: 503 });
    if (request.method === "GET" && url.pathname === "/health")
      return Response.json({ status: "ok", lineage: LINEAGE, cohort: env.PILOT_CCTLD.split(",") });
    if (request.method === "GET" && url.pathname === "/v1/state") {
      const cctld = url.searchParams.get("cctld") ?? "";
      const key = url.searchParams.get("key") ?? "";
      if (!/^[a-z]{2,3}$/.test(cctld) || !key || key.length > 256) return Response.json({ error: "invalid query" }, { status: 400 });
      const id = env.PILLAR_STATE.idFromName(`state:${cctld}:${key}`);
      return env.PILLAR_STATE.get(id).fetch("https://pillar/state?key=" + encodeURIComponent(`state:${cctld}:${key}`));
    }
    if (request.method === "POST" && url.pathname === "/v1/merge") {
      const raw = await request.text();
      if (new TextEncoder().encode(raw).length > 2_000_000) return Response.json({ error: "payload too large" }, { status: 413 });
      let body: { events?: PillarEnvelope[] };
      try { body = JSON.parse(raw) as { events?: PillarEnvelope[] }; } catch { return Response.json({ error: "invalid JSON" }, { status: 400 }); }
      if (!Array.isArray(body.events) || body.events.length < 1 || body.events.length > Math.min(Number(env.MAX_BATCH_EVENTS) || MAX_BATCH_EVENTS, MAX_BATCH_EVENTS))
        return Response.json({ error: "invalid batch size" }, { status: 400 });
      const allowed = new Set(env.PILOT_CCTLD.split(","));
      const trusted = JSON.parse(env.TRUSTED_NODE_KEYS || "{}") as Record<string, string>;
      for (const event of body.events) {
        if (!allowed.has(event.cctld)) return Response.json({ error: "ccTLD not enabled" }, { status: 403 });
        if (!await verifyEnvelope(event, trusted)) return Response.json({ error: "invalid signature or provenance" }, { status: 401 });
      }
      const scopes = [...new Set(body.events.map(e => `state:${e.cctld}:${e.key}`))];
      if (scopes.length !== 1) return Response.json({ error: "one key scope per merge batch" }, { status: 400 });
      const id = env.PILLAR_STATE.idFromName(scopes[0]);
      return env.PILLAR_STATE.get(id).fetch("https://pillar/merge", { method: "POST", headers: { "content-type": "application/json" }, body: raw });
    }
    return new Response("Not Found", { status: 404 });
  }
};
