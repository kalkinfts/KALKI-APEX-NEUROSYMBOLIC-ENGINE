import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createSimulation } from "./simulator.mjs";

function convergentScenario() {
  const sim = createSimulation({ nodeCount: 4, seed: 1983, maxMessagesPerPeerPerRound: 8 });
  sim.write("node-0", "world.weather", { celsius: 27 });
  sim.setPartitions([["node-0", "node-1"], ["node-2", "node-3"]]);
  sim.write("node-2", "world.energy", { kwh: 42 });
  sim.run(4);
  assert.equal(sim.converged(), false);
  sim.healPartitions();
  sim.run(20);
  return sim;
}

test("partition healing converges every honest online replica", () => {
  const sim = convergentScenario();
  assert.equal(sim.converged(), true);
  assert.equal(new Set(sim.nodes().map((node) => node.stateRoot)).size, 1);
});

test("simulation is deterministic for the same seed and actions", () => {
  const first = convergentScenario().report();
  const second = convergentScenario().report();
  assert.deepEqual(first, second);
});

test("offline nodes recover missing events after restart", () => {
  const sim = createSimulation({ nodeCount: 3, seed: 7 });
  sim.setOnline("node-2", false);
  sim.write("node-0", "alpha", 1);
  sim.run(5);
  sim.setOnline("node-2", true);
  sim.run(10);
  assert.equal(sim.converged(), true);
});

test("tampered events are rejected and never enter honest state", () => {
  const sim = createSimulation({ nodeCount: 3, seed: 11 });
  const event = sim.write("node-0", "safe.value", "original");
  sim.tamper(event.eventId);
  sim.run(8);
  assert.ok(sim.metrics().rejectedTampered > 0);
  assert.equal(sim.nodes().some((node) => node.state.safe?.value === "original"), false);
});

test("per-peer replication budgets are enforced", () => {
  const sim = createSimulation({ nodeCount: 5, seed: 99, maxMessagesPerPeerPerRound: 1 });
  for (let i = 0; i < 20; i += 1) sim.write("node-0", `key-${i}`, i);
  sim.run(3);
  assert.ok(sim.metrics().maxMessagesInAnyPeerRound <= 1);
});

test("actor sequence equivocation is quarantined", () => {
  const sim = createSimulation({ nodeCount: 2, seed: 13 });
  sim.write("node-0", "key", "first");
  sim.injectEquivocation("node-0", 1, "key", "forged");
  sim.run(4);
  assert.ok(sim.metrics().rejectedEquivocations > 0);
  assert.equal(sim.nodes().some((node) => node.state.key === "forged"), false);
});

test("special object keys remain ordinary data keys", () => {
  const sim = createSimulation({ nodeCount: 2 });
  sim.write("node-0", "__proto__", { safe: true });
  sim.run(4);
  assert.equal(Object.hasOwn(sim.nodes()[0].state, "__proto__"), true);
  assert.equal(sim.nodes()[1].state["__proto__"].value.safe, true);
});

test("overlapping partition membership is rejected", () => {
  const sim = createSimulation({ nodeCount: 3 });
  sim.setPartitions([["node-0"], ["node-1", "node-2"]]);
  const before = sim.nodes().map((node) => node.partition);
  assert.throws(
    () => sim.setPartitions([["node-0", "node-1"], ["node-1", "node-2"]]),
    /multiple partitions/
  );
  assert.deepEqual(sim.nodes().map((node) => node.partition), before);
});

test("offline nodes cannot originate writes", () => {
  const sim = createSimulation({ nodeCount: 2 });
  sim.setOnline("node-0", false);
  assert.throws(() => sim.write("node-0", "key", "value"), /offline/);
});

test("oversized payloads are rejected before event creation", () => {
  const sim = createSimulation({ nodeCount: 2 });
  assert.throws(() => sim.write("node-0", "large", "x".repeat(12_001)), /12000/);
  assert.equal(sim.nodes()[0].acceptedEvents, 0);
});

test("later tombstones deterministically remove prior values", () => {
  const sim = createSimulation({ nodeCount: 2 });
  sim.write("node-0", "profile.name", "Ada");
  sim.write("node-0", "profile.name", null, { tombstone: true });
  sim.run(8);
  assert.equal(Object.hasOwn(sim.nodes()[0].state, "profile.name"), false);
  assert.equal(sim.converged(), true);
});

test("packet loss is repeatable for a fixed seed", () => {
  const scenario = () => {
    const sim = createSimulation({ nodeCount: 5, seed: 12345, dropRate: 0.35, maxMessagesPerPeerPerRound: 2 });
    for (let i = 0; i < 5; i += 1) sim.write(`node-${i}`, `k-${i}`, i);
    sim.run(30);
    return sim.report();
  };
  assert.deepEqual(scenario(), scenario());
});

test("oversized replication messages are not accepted by peers", () => {
  const sim = createSimulation({ nodeCount: 2, maxMessageBytes: 128 });
  sim.write("node-0", "large", "x".repeat(300));
  sim.run(2);
  assert.ok(sim.metrics().oversized > 0);
  assert.equal(sim.nodes()[1].acceptedEvents, 0);
});

test("browser studio exposes the simulation boundary and core controls", async () => {
  const html = await readFile(new URL("./index.html", import.meta.url), "utf8");
  for (const control of ["create", "run", "partition", "heal", "write", "crash", "tamper", "equivocate", "export"]) {
    assert.match(html, new RegExp(`id="${control}"`));
  }
  assert.match(html, /type="module"/);
  assert.match(html, /checksum is not cryptographic/);
  assert.doesNotMatch(html, /<script[^>]+src=["']https?:/);
});
