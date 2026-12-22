# Repository Restore Points — 2026-12-20

These Git branches were created before further DVDE changes. Each points to the exact branch tip that existed at backup time and preserves that commit's reachable Git history.

| Workstream | Restore branch | Source branch |
|---|---|---|
| Main baseline | backup/2026-12-20-main | main |
| Sovereign P2P proof base | backup/2026-12-20-pr4 | aether-forge/sovereign-p2p-proof |
| INFINITY FUSED foundation | backup/2026-12-20-pr6 | infinity-fused/full-stack-foundation |
| Savings/admin hardening | backup/2026-12-20-pr7 | infinity-fused/savings-admin-hardening |
| Regional proof mesh + BPF IR | backup/2026-12-20-pr8 | infinity-everywhere/uk-regional-proof-mesh |
| Q16.16/WebGPU compute | backup/2026-12-20-pr10 | infinity-q16-webgpu/deterministic-kernel |

## Scope and limitations

- These are GitHub repository restore-point branches, not independent offsite backups.
- They preserve tracked Git history reachable from each branch tip.
- They do not back up Supabase databases, Vercel configuration, GitHub secrets, external accounts, local device files, or untracked local files.
- No database export or restore drill was performed.
- Do not delete these refs until an independent backup and restore test exists.

To restore a workstream, create a new working branch from the corresponding backup/2026-12-20-prN ref and review its PR diff before applying it to the active integration branch.
