from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_optimize_returns_proposal_not_execution():
    payload = {
        "request_id": "api-demo-1",
        "currency": "USD",
        "unit": "pallet",
        "nodes": [
            {"node_id": "a", "balance": 10},
            {"node_id": "b", "balance": -10},
        ],
        "edges": [
            {"edge_id": "ab", "source": "a", "target": "b", "capacity": 10, "unit_cost": 7}
        ],
    }
    response = client.post("/v1/allocations/optimize", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "OPTIMAL"
    assert data["total_cost"] == 70
    assert data["execution_state"] == "PROPOSAL_ONLY"
    assert len(data["input_sha256"]) == 64
    assert data["routes"][0]["allocated_units"] == 10


def test_rejects_untrusted_origin_when_configured():
    # CORS is deliberately disabled by default; this endpoint remains same-origin/API-key protected.
    response = client.options(
        "/v1/allocations/optimize",
        headers={"Origin": "https://untrusted.example", "Access-Control-Request-Method": "POST"},
    )
    assert "access-control-allow-origin" not in response.headers


def test_pwa_root_is_served():
    response = client.get('/')
    assert response.status_code == 200
    assert 'KALKI Freight Allocation Engine' in response.text

def test_csv_upload_endpoint_returns_proposal():
    response = client.post(
        '/v1/allocations/optimize-csv',
        data={'request_id': 'csv-api-1', 'currency': 'USD', 'unit': 'pallet'},
        files={
            'nodes_file': ('nodes.csv', 'node_id,balance\na,10\nb,-10\n', 'text/csv'),
            'edges_file': ('edges.csv', 'edge_id,source,target,capacity,unit_cost\ne1,a,b,10,3\n', 'text/csv'),
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()['total_cost'] == 30


def test_readiness_endpoint_reports_storage_mode():
    response = client.get('/ready')
    assert response.status_code == 200
    assert response.json()['status'] == 'ready'
