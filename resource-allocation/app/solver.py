from ortools.graph.python import min_cost_flow

from app.canonical import payload_sha256
from app.schemas import AllocationRequest, AllocationResult, RouteAllocation


def solve_allocation(payload: AllocationRequest) -> AllocationResult:
    """Solve a single-commodity capacitated minimum-cost-flow problem."""
    node_index = {node.node_id: index for index, node in enumerate(payload.nodes)}
    solver = min_cost_flow.SimpleMinCostFlow()

    for edge in payload.edges:
        solver.add_arc_with_capacity_and_unit_cost(
            node_index[edge.source], node_index[edge.target], edge.capacity, edge.unit_cost
        )
    for node in payload.nodes:
        solver.set_node_supply(node_index[node.node_id], node.balance)

    status = solver.solve()
    if status == solver.INFEASIBLE:
        return AllocationResult(
            request_id=payload.request_id, status="INFEASIBLE",
            currency=payload.currency, unit=payload.unit, total_cost=None, routes=[],
            input_sha256=payload_sha256(payload)
        )
    if status != solver.OPTIMAL:
        raise RuntimeError(f"OR-Tools returned unexpected solver status: {status}")

    routes = []
    for index, edge in enumerate(payload.edges):
        flow = solver.flow(index)
        if flow > 0:
            routes.append(RouteAllocation(
                edge_id=edge.edge_id, source=edge.source, target=edge.target,
                allocated_units=flow, capacity=edge.capacity, unit_cost=edge.unit_cost,
                route_cost=flow * edge.unit_cost
            ))
    return AllocationResult(
        request_id=payload.request_id, status="OPTIMAL", currency=payload.currency,
        unit=payload.unit, total_cost=solver.optimal_cost(), routes=routes,
        input_sha256=payload_sha256(payload)
    )
