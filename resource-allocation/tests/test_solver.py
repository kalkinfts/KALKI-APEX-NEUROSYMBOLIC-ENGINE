import pytest

from app.schemas import AllocationRequest, EdgeInput, NodeInput
from app.solver import solve_allocation


def sample_request() -> AllocationRequest:
    return AllocationRequest(
        request_id="freight-demo-001",
        currency="USD",
        unit="pallet",
        nodes=[
            NodeInput(node_id="origin", balance=100),
            NodeInput(node_id="hub-a", balance=0),
            NodeInput(node_id="hub-b", balance=0),
            NodeInput(node_id="port", balance=-40),
            NodeInput(node_id="depot", balance=-60),
        ],
        edges=[
            EdgeInput(edge_id="e1", source="origin", target="hub-a", capacity=80, unit_cost=4),
            EdgeInput(edge_id="e2", source="origin", target="hub-b", capacity=50, unit_cost=6),
            EdgeInput(edge_id="e3", source="hub-a", target="hub-b", capacity=40, unit_cost=2),
            EdgeInput(edge_id="e4", source="hub-a", target="port", capacity=50, unit_cost=5),
            EdgeInput(edge_id="e5", source="hub-b", target="port", capacity=30, unit_cost=3),
            EdgeInput(edge_id="e6", source="hub-b", target="depot", capacity=70, unit_cost=4),
        ],
    )


def test_solves_feasible_network_and_respects_capacity_and_conservation():
    result = solve_allocation(sample_request())

    assert result.status == "OPTIMAL"
    assert result.total_cost == 960
    assert sum(route.allocated_units for route in result.routes if route.edge_id in {"e1", "e2"}) == 100
    assert all(route.allocated_units <= route.capacity for route in result.routes)
    assert all(route.allocated_units > 0 for route in result.routes)
    assert sum(route.route_cost for route in result.routes) == result.total_cost
    net = {node.node_id: 0 for node in sample_request().nodes}
    for route in result.routes:
        net[route.source] += route.allocated_units
        net[route.target] -= route.allocated_units
    assert net == {node.node_id: node.balance for node in sample_request().nodes}


def test_rejects_unknown_endpoint():
    payload = sample_request().model_dump()
    payload["edges"][0]["target"] = "missing"
    with pytest.raises(ValueError, match="unknown node"):
        solve_allocation(AllocationRequest.model_validate(payload))


def test_rejects_non_conserving_balances():
    payload = sample_request().model_dump()
    payload["nodes"][0]["balance"] = 99
    with pytest.raises(ValueError, match="sum to zero"):
        solve_allocation(AllocationRequest.model_validate(payload))


def test_reports_infeasible_network():
    payload = sample_request().model_dump()
    payload["edges"] = [payload["edges"][0]]
    result = solve_allocation(AllocationRequest.model_validate(payload))
    assert result.status == "INFEASIBLE"
    assert result.routes == []


def test_rejects_duplicate_node_ids():
    payload = sample_request().model_dump()
    payload["nodes"][1]["node_id"] = "origin"
    with pytest.raises(ValueError, match="duplicate node"):
        AllocationRequest.model_validate(payload)


def test_rejects_negative_costs_and_zero_capacity():
    payload = sample_request().model_dump()
    payload["edges"][0]["unit_cost"] = -1
    with pytest.raises(ValueError):
        AllocationRequest.model_validate(payload)
    payload = sample_request().model_dump()
    payload["edges"][0]["capacity"] = 0
    with pytest.raises(ValueError):
        AllocationRequest.model_validate(payload)


def test_result_binds_canonical_input_digest():
    from app.canonical import payload_sha256

    payload = sample_request()
    result = solve_allocation(payload)
    assert result.input_sha256 == payload_sha256(payload)
    assert len(result.input_sha256) == 64
