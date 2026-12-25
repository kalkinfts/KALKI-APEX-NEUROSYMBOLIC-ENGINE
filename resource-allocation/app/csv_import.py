import csv
import io

from app.schemas import AllocationRequest, EdgeInput, NodeInput


def request_from_csv(*, request_id: str, currency: str, unit: str,
                     nodes_csv: str, edges_csv: str) -> AllocationRequest:
    node_reader = csv.DictReader(io.StringIO(nodes_csv))
    edge_reader = csv.DictReader(io.StringIO(edges_csv))
    if node_reader.fieldnames != ["node_id", "balance"]:
        raise ValueError("nodes CSV headers must be: node_id,balance")
    if edge_reader.fieldnames != ["edge_id", "source", "target", "capacity", "unit_cost"]:
        raise ValueError("edges CSV headers must be: edge_id,source,target,capacity,unit_cost")
    try:
        nodes = [NodeInput(node_id=row["node_id"].strip(), balance=int(row["balance"]))
                 for row in node_reader]
        edges = [EdgeInput(
            edge_id=row["edge_id"].strip(), source=row["source"].strip(),
            target=row["target"].strip(), capacity=int(row["capacity"]),
            unit_cost=int(row["unit_cost"])
        ) for row in edge_reader]
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("CSV contains a missing or invalid field") from exc
    return AllocationRequest(request_id=request_id, currency=currency, unit=unit,
                             nodes=nodes, edges=edges)
