export interface PeerTelemetry {
  nodeId: string;
  utilityMilli: number;
  p99LatencyMs: number;
  errorRatePpm: number;
  lastSyncMs: number;
}
export interface FanoutPolicy {
  maxFanout: number;
  p99BudgetMs: number;
  errorBudgetPpm: number;
  minIntervalMs: number;
  maxIntervalMs: number;
  nowMs: number;
  tokenBudget: number;
}
export interface FanoutPlan {
  selectedPeerIds: string[];
  nextIntervalMs: number;
  tokensConsumed: number;
  deferredPeerIds: string[];
}
/** Deterministic integer-only peer scoring and bounded SLO-aware sync planning. */
export function planFanout(peers: PeerTelemetry[], policy: FanoutPolicy): FanoutPlan {
  if (!Number.isSafeInteger(policy.maxFanout) || policy.maxFanout < 0 || policy.maxFanout > 128 ||
      !Number.isSafeInteger(policy.p99BudgetMs) || policy.p99BudgetMs < 1 || policy.p99BudgetMs > 1_000_000_000 ||
      !Number.isSafeInteger(policy.errorBudgetPpm) || policy.errorBudgetPpm < 0 ||
      !Number.isSafeInteger(policy.minIntervalMs) || policy.minIntervalMs < 1 ||
      policy.maxIntervalMs < policy.minIntervalMs || policy.maxIntervalMs > 1_000_000_000 || !Number.isSafeInteger(policy.nowMs) || policy.nowMs < 0 || !Number.isSafeInteger(policy.tokenBudget) || policy.tokenBudget < 0)
    throw new Error("invalid fanout policy");
  if (peers.length > 1024 || new Set(peers.map(peer => peer.nodeId)).size !== peers.length) throw new Error("peer set exceeds bounds or contains duplicate IDs");
  for (const peer of peers) {
    if (!/^[a-zA-Z0-9._-]{1,64}$/.test(peer.nodeId) ||
        !Number.isSafeInteger(peer.utilityMilli) || peer.utilityMilli < 0 || peer.utilityMilli > 1_000_000 ||
        !Number.isSafeInteger(peer.p99LatencyMs) || peer.p99LatencyMs < 0 || peer.p99LatencyMs > 1_000_000_000 ||
        !Number.isSafeInteger(peer.errorRatePpm) || peer.errorRatePpm < 0 || peer.errorRatePpm > 1_000_000 ||
        !Number.isSafeInteger(peer.lastSyncMs) || peer.lastSyncMs < 0)
      throw new Error("invalid peer telemetry");
  }
  const healthy = peers.filter(p => p.p99LatencyMs <= policy.p99BudgetMs && p.errorRatePpm <= policy.errorBudgetPpm);
  const score = (p: PeerTelemetry) =>
    Math.floor((p.utilityMilli * Math.max(0, 1_000_000 - p.errorRatePpm)) / (p.p99LatencyMs + 1)) +
    Math.floor(p.utilityMilli * Math.min(1_000_000, Math.floor(Math.min(policy.maxIntervalMs, Math.max(0, policy.nowMs - p.lastSyncMs)) * 1_000_000 / policy.maxIntervalMs)) / 1_000_000);
  healthy.sort((a,b) => score(b) - score(a) || (a.nodeId < b.nodeId ? -1 : a.nodeId > b.nodeId ? 1 : 0));
  const tokensConsumed = Math.min(policy.tokenBudget, policy.maxFanout, healthy.length);
  const selected = healthy.slice(0, tokensConsumed);
  const deferred = peers.filter(p => !selected.some(s => s.nodeId === p.nodeId)).map(p => p.nodeId).sort();
  const worstP99 = peers.reduce((m,p) => Math.max(m,p.p99LatencyMs), 0);
  const worstError = peers.reduce((m,p) => Math.max(m,p.errorRatePpm), 0);
  const latencyPressure = Math.min(1_000_000, Math.floor(worstP99 * 1_000_000 / policy.p99BudgetMs));
  const errorPressure = Math.min(1_000_000, Math.floor(worstError * 1_000_000 / Math.max(1, policy.errorBudgetPpm)));
  const pressure = Math.max(latencyPressure, errorPressure);
  const interval = policy.minIntervalMs +
    Math.floor((policy.maxIntervalMs - policy.minIntervalMs) * pressure / 1_000_000);
  return {
    selectedPeerIds: selected.map(p => p.nodeId),
    nextIntervalMs: Math.max(policy.minIntervalMs, Math.min(policy.maxIntervalMs, interval)),
    tokensConsumed,
    deferredPeerIds: deferred
  };
}
