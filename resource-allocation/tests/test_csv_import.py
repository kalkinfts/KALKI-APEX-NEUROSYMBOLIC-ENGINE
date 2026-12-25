from app.csv_import import request_from_csv


def test_csv_ingestion_builds_validated_request():
    payload = request_from_csv(
        request_id="csv-001",
        currency="USD",
        unit="pallet",
        nodes_csv="node_id,balance\norigin,5\nstore,-5\n",
        edges_csv="edge_id,source,target,capacity,unit_cost\nlane-1,origin,store,8,12\n",
    )
    assert payload.nodes[0].node_id == "origin"
    assert payload.edges[0].capacity == 8


def test_csv_ingestion_rejects_unexpected_headers():
    try:
        request_from_csv(
            request_id="csv-002", currency="USD", unit="pallet",
            nodes_csv="id,balance\na,1\nb,-1\n",
            edges_csv="edge_id,source,target,capacity,unit_cost\ne,a,b,1,1\n",
        )
    except ValueError as exc:
        assert "headers must be" in str(exc)
    else:
        raise AssertionError("unexpected CSV headers must be rejected")
