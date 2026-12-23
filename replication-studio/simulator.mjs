const textEncoder = new TextEncoder();

function stable(value) {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stable(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function fingerprint(event) {
  return stable({
    actorId: event.actorId,
    sequence: event.sequence,
    hlc: event.hlc,
    key: event.key,
    value: event.value,
    tombstone: event.tombstone,
    integrityValid: event.integrityValid,
  });
}

function compareEvents(a, b) {
  return a.hlc - b.hlc || a.actorId.localeCompare(b.actorId) || a.sequence - b.sequence;
}

// FNV-1a is deliberately only a display checksum for this browser simulation.
// It is not a cryptographic digest and must never authenticate real messages.
function simulationChecksum(input) {
  let hash = 0xcbf29ce484222325n;
  for (const byte of textEncoder.encode(input)) {
    hash ^= BigInt(byte);
    hash = BigInt.asUintN(64, hash * 0x100000001b3n);
  }
  return hash.toString(16).padStart(16, "0");
}

function seededRandom(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = state;
    value = Math.imul(value ^ (value >>> 15), value | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
}

export function createSimulation({
  nodeCount = 4,
  seed = 1983,
  maxMessagesPerPeerPerRound = 4,
  dropRate = 0,
  maxMessageBytes = 16_384,
} = {}) {
  if (!Number.isInteger(nodeCount) || nodeCount < 2 || nodeCount > 64) {
    throw new RangeError("nodeCount must be an integer between 2 and 64");
  }
  if (!Number.isInteger(maxMessagesPerPeerPerRound) || maxMessagesPerPeerPerRound < 1) {
    throw new RangeError("maxMessagesPerPeerPerRound must be a positive integer");
  }
  if (!(dropRate >= 0 && dropRate <= 1)) throw new RangeError("dropRate must be between 0 and 1");
  if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 128) {
    throw new RangeError("maxMessageBytes must be at least 128");
  }

  const random = seededRandom(seed);
  const nodes = Array.from({ length: nodeCount }, (_, index) => ({
    id: `node-${index}`,
    online: true,
    partition: "all",
    events: new Map(),
    quarantined: new Set(),
    state: {},
    stateRoot: simulationChecksum("{}"),
    nextSequence: 0,
  }));
  const counters = {
    rounds: 0,
    messages: 0,
    bytes: 0,
    dropped: 0,
    duplicates: 0,
    rejectedTampered: 0,
    rejectedEquivocations: 0,
    oversized: 0,
    maxMessagesInAnyPeerRound: 0,
  };
  let logicalClock = 0;
  let eventCounter = 0;

  const nodeById = (id) => {
    const node = nodes.find((candidate) => candidate.id === id);
    if (!node) throw new RangeError(`Unknown node: ${id}`);
    return node;
  };

  function rebuild(node) {
    const winners = new Map();
    const accepted = [...node.events.values()]
      .filter((event) => event.integrityValid && !node.quarantined.has(event.eventId))
      .sort(compareEvents);
    for (const event of accepted) {
      const previous = winners.get(event.key);
      if (!previous || compareEvents(previous, event) < 0) winners.set(event.key, event);
    }
    const stateEntries = [...winners.entries()]
      .filter(([, event]) => !event.tombstone)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, event]) => [key, { value: event.value, actorId: event.actorId, hlc: event.hlc }]);
    const state = Object.fromEntries(stateEntries);
    node.state = state;
    node.stateRoot = simulationChecksum(stable(state));
  }

  function acceptedEvents(node) {
    return [...node.events.values()]
      .filter((event) => event.integrityValid && !node.quarantined.has(event.eventId))
      .sort((a, b) => a.eventId.localeCompare(b.eventId));
  }

  function write(nodeId, key, value, { tombstone = false } = {}) {
    if (typeof key !== "string" || key.length < 1 || key.length > 256) {
      throw new TypeError("key must contain 1 to 256 characters");
    }
    const node = nodeById(nodeId);
    if (!node.online) throw new Error("Cannot write while node is offline");
    let encodedValue;
    try { encodedValue = JSON.stringify(value); }
    catch { throw new TypeError("value must be JSON-serializable"); }
    if (encodedValue === undefined || encodedValue.length > 12_000) {
      throw new RangeError("value must serialize to at most 12000 characters");
    }
    const safeValue = JSON.parse(encodedValue);
    node.nextSequence += 1;
    logicalClock += 1;
    eventCounter += 1;
    const event = {
      eventId: `${node.id}:${node.nextSequence}`,
      actorId: node.id,
      sequence: node.nextSequence,
      hlc: logicalClock,
      key,
      value: safeValue,
      tombstone,
      integrityValid: true,
      createdOrder: eventCounter,
    };
    node.events.set(event.eventId, event);
    rebuild(node);
    return { ...event };
  }

  function setPartitions(groups) {
    if (!Array.isArray(groups)) throw new TypeError("groups must be an array");
    const assigned = new Set();
    groups.forEach((group) => {
      if (!Array.isArray(group) || group.length === 0) {
        throw new TypeError("each partition group must be a non-empty array");
      }
      for (const id of group) {
        nodeById(id);
        if (assigned.has(id)) throw new TypeError(`Node assigned to multiple partitions: ${id}`);
        assigned.add(id);
      }
    });
    for (const node of nodes) node.partition = `isolated:${node.id}`;
    groups.forEach((group, groupIndex) => {
      for (const id of group) nodeById(id).partition = `partition:${groupIndex}`;
    });
  }

  function healPartitions() {
    for (const node of nodes) node.partition = "all";
  }

  function setOnline(nodeId, online) {
    nodeById(nodeId).online = Boolean(online);
  }

  function tamper(eventId) {
    let found = false;
    for (const node of nodes) {
      const event = node.events.get(eventId);
      if (event) {
        event.integrityValid = false;
        node.quarantined.add(eventId);
        rebuild(node);
        found = true;
      }
    }
    if (!found) throw new RangeError(`Unknown event: ${eventId}`);
  }

  function injectEquivocation(actorId, sequence, key, value) {
    const source = nodeById(actorId);
    const original = source.events.get(`${actorId}:${sequence}`);
    if (!original) throw new RangeError("Original event does not exist");
    const target = nodes.find((node) => node.id !== actorId);
    const forged = {
      ...original,
      key,
      value,
      createdOrder: ++eventCounter,
      integrityValid: true,
    };
    target.events.set(forged.eventId, forged);
    rebuild(target);
  }

  function transfer(source, destination, event) {
    const existing = destination.events.get(event.eventId);
    if (existing) {
      if (fingerprint(existing) !== fingerprint(event)) {
        destination.quarantined.add(event.eventId);
        source.quarantined.add(event.eventId);
        rebuild(destination);
        rebuild(source);
        counters.rejectedEquivocations += 1;
      } else {
        counters.duplicates += 1;
      }
      return;
    }
    if (!event.integrityValid || source.quarantined.has(event.eventId)) {
      destination.quarantined.add(event.eventId);
      counters.rejectedTampered += 1;
      return;
    }
    destination.events.set(event.eventId, { ...event });
    rebuild(destination);
  }

  function run(roundCount = 1) {
    if (!Number.isInteger(roundCount) || roundCount < 1 || roundCount > 10_000) {
      throw new RangeError("roundCount must be an integer between 1 and 10000");
    }
    for (let round = 0; round < roundCount; round += 1) {
      counters.rounds += 1;
      const peerRoundCounts = new Map();
      for (let leftIndex = 0; leftIndex < nodes.length; leftIndex += 1) {
        for (let rightIndex = leftIndex + 1; rightIndex < nodes.length; rightIndex += 1) {
          const left = nodes[leftIndex];
          const right = nodes[rightIndex];
          if (!left.online || !right.online || left.partition !== right.partition) continue;
          for (const [source, destination] of [[left, right], [right, left]]) {
            const pairKey = `${source.id}->${destination.id}`;
            let sent = peerRoundCounts.get(pairKey) || 0;
            const deltas = [...source.events.values()]
              .filter((event) => !destination.events.has(event.eventId) ||
                fingerprint(destination.events.get(event.eventId)) !== fingerprint(event))
              .sort((a, b) => a.eventId.localeCompare(b.eventId));
            for (const event of deltas) {
              if (sent >= maxMessagesPerPeerPerRound) break;
              const byteLength = textEncoder.encode(stable(event)).length;
              if (byteLength > maxMessageBytes) {
                counters.oversized += 1;
                destination.quarantined.add(event.eventId);
                continue;
              }
              sent += 1;
              if (random() < dropRate) {
                counters.dropped += 1;
                continue;
              }
              counters.messages += 1;
              counters.bytes += byteLength;
              transfer(source, destination, event);
            }
            peerRoundCounts.set(pairKey, sent);
            counters.maxMessagesInAnyPeerRound = Math.max(
              counters.maxMessagesInAnyPeerRound, sent
            );
          }
        }
      }
    }
    return report();
  }

  function converged() {
    const online = nodes.filter((node) => node.online);
    if (online.length < 2) return false;
    const firstRoot = online[0].stateRoot;
    const firstEvents = stable(acceptedEvents(online[0]).map(fingerprint));
    return online.every((node) =>
      node.stateRoot === firstRoot && stable(acceptedEvents(node).map(fingerprint)) === firstEvents
    );
  }

  function metrics() {
    return { ...counters, convergence: converged() };
  }

  function report() {
    return {
      seed,
      rounds: counters.rounds,
      converged: converged(),
      metrics: metrics(),
      nodes: nodes.map((node) => ({
        id: node.id,
        online: node.online,
        partition: node.partition,
        acceptedEvents: acceptedEvents(node).length,
        quarantinedEvents: node.quarantined.size,
        state: JSON.parse(JSON.stringify(node.state)),
        stateRoot: node.stateRoot,
      })),
    };
  }

  return {
    write,
    setPartitions,
    healPartitions,
    setOnline,
    tamper,
    injectEquivocation,
    run,
    converged,
    metrics,
    report,
    nodes: () => report().nodes,
  };
}
