from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator


class NodeInput(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    node_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    balance: int = Field(ge=-(2**60), le=2**60)


class EdgeInput(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    edge_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    source: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=128)
    capacity: int = Field(gt=0, le=2**60)
    unit_cost: int = Field(ge=0, le=2**60)


class AllocationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    request_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    currency: str = Field(min_length=3, max_length=3, pattern=r"^[A-Z]{3}$")
    unit: str = Field(min_length=1, max_length=32, pattern=r"^[A-Za-z0-9._-]+$")
    nodes: list[NodeInput] = Field(min_length=2, max_length=10_000)
    edges: list[EdgeInput] = Field(min_length=1, max_length=100_000)

    @model_validator(mode="after")
    def validate_network(self) -> "AllocationRequest":
        node_ids = [node.node_id for node in self.nodes]
        if len(node_ids) != len(set(node_ids)):
            raise ValueError("duplicate node id")
        edge_ids = [edge.edge_id for edge in self.edges]
        if len(edge_ids) != len(set(edge_ids)):
            raise ValueError("duplicate edge id")
        known = set(node_ids)
        for edge in self.edges:
            if edge.source not in known or edge.target not in known:
                raise ValueError(f"edge {edge.edge_id} references unknown node")
            if edge.source == edge.target:
                raise ValueError(f"edge {edge.edge_id} cannot be a self-loop")
        if sum(node.balance for node in self.nodes) != 0:
            raise ValueError("node balances must sum to zero")
        if sum(abs(node.balance) for node in self.nodes) > 2**60:
            raise ValueError("aggregate node balance exceeds the safe solver bound")
        if sum(edge.capacity * edge.unit_cost for edge in self.edges) > 2**62:
            raise ValueError("aggregate objective exceeds the safe integer solver bound")
        return self


class RouteAllocation(BaseModel):
    edge_id: str
    source: str
    target: str
    allocated_units: int
    capacity: int
    unit_cost: int
    route_cost: int


class AllocationResult(BaseModel):
    request_id: str
    status: Literal["OPTIMAL", "INFEASIBLE"]
    currency: str
    unit: str
    total_cost: int | None
    routes: list[RouteAllocation]
    input_sha256: str
    execution_state: Literal["PROPOSAL_ONLY"] = "PROPOSAL_ONLY"
    solver: str = "Google OR-Tools SimpleMinCostFlow"
