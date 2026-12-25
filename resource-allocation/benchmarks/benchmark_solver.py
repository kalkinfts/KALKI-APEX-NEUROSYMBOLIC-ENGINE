import argparse
import json
import time

from app.schemas import AllocationRequest, EdgeInput, NodeInput
from app.solver import solve_allocation


def build_star_case(destinations: int) -> AllocationRequest:
    if destinations < 1 or destinations > 9_999:
        raise ValueError("destinations must be between 1 and 9999")
    nodes = [NodeInput(node_id="origin", balance=destinations)]
    edges = []
    for index in range(destinations):
        node_id = f"destination-{index:05d}"
        nodes.append(NodeInput(node_id=node_id, balance=-1))
        edges.append(EdgeInput(
            edge_id=f"lane-{index:05d}",
            source="origin",
            target=node_id,
            capacity=1,
            unit_cost=(index % 17) + 1,
        ))
    return AllocationRequest(
        request_id=f"benchmark-{destinations}",
        currency="USD",
        unit="pallet",
        nodes=nodes,
        edges=edges,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure OR-Tools allocation latency on deterministic star graphs.")
    parser.add_argument("--sizes", nargs="+", type=int, default=[100, 1_000, 5_000])
    args = parser.parse_args()
    results = []
    for size in args.sizes:
        payload = build_star_case(size)
        started = time.perf_counter()
        result = solve_allocation(payload)
        elapsed_ms = (time.perf_counter() - started) * 1_000
        results.append({
            "nodes": len(payload.nodes),
            "edges": len(payload.edges),
            "elapsed_ms": round(elapsed_ms, 3),
            "status": result.status,
            "total_cost": result.total_cost,
            "input_sha256": result.input_sha256,
        })
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
