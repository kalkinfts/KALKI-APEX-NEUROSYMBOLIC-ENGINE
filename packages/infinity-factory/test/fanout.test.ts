import { describe, expect, it } from "vitest";
import { planFanout, type PeerTelemetry } from "../src/fanout";
const peers: PeerTelemetry[] = [
  { nodeId:"mu", utilityMilli:900, p99LatencyMs:20, errorRatePpm:100, lastSyncMs:0 },
  { nodeId:"in", utilityMilli:700, p99LatencyMs:40, errorRatePpm:500, lastSyncMs:0 },
  { nodeId:"jp", utilityMilli:800, p99LatencyMs:900, errorRatePpm:100, lastSyncMs:0 },
  { nodeId:"de", utilityMilli:500, p99LatencyMs:30, errorRatePpm:900_000, lastSyncMs:0 }
];
describe("bounded SLO-aware fanout planner", () => {
  it("selects deterministic healthy peers within fanout and token limits", () => {
    const plan = planFanout(peers, { maxFanout:2, p99BudgetMs:100, errorBudgetPpm:10_000, minIntervalMs:100, maxIntervalMs:10_000, nowMs:1, tokenBudget:1 });
    expect(plan.selectedPeerIds).toEqual(["mu"]);
    expect(plan.tokensConsumed).toBe(1);
    expect(plan.deferredPeerIds).toEqual(["de","in","jp"]);
  });
  it("backs off sync interval as observed latency exceeds budget", () => {
    const plan = planFanout(peers, { maxFanout:4, p99BudgetMs:100, errorBudgetPpm:10_000, minIntervalMs:100, maxIntervalMs:10_000, nowMs:1, tokenBudget:4 });
    expect(plan.nextIntervalMs).toBe(10_000);
  });
  it("rejects invalid policy instead of creating unbounded fanout", () => {
    expect(() => planFanout(peers, { maxFanout:1000, p99BudgetMs:0, errorBudgetPpm:0, minIntervalMs:1, maxIntervalMs:10, nowMs:0, tokenBudget:10 })).toThrow();
  });
});
