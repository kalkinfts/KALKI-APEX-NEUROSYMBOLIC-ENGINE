"""Local NumPy reference run; no network comparison or speedup claim."""
from __future__ import annotations
import argparse
import json
import time
import numpy as np
from apex_spec.ages import ApexTrifoldingNode

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dim", type=int, default=8192)
    parser.add_argument("--steps", type=int, default=20)
    args = parser.parse_args()
    if args.dim <= 0 or args.steps <= 0:
        parser.error("--dim and --steps must be positive")
    node = ApexTrifoldingNode("reference-node", dim=args.dim, seed=42)
    rng = np.random.default_rng(43)
    start = time.perf_counter()
    last = None
    for step in range(args.steps):
        last = node.step(rng.standard_normal(args.dim).astype(np.float32), step)
    elapsed = time.perf_counter() - start
    print(json.dumps({
        "mode": "single_process_simulation", "steps": args.steps, "dimension": args.dim,
        "elapsed_seconds": elapsed, "steps_per_second": args.steps / elapsed,
        "last_step": last, "network_speedup_claimed": False, "gpu_or_cxl_measured": False,
    }, indent=2))

if __name__ == "__main__":
    main()
