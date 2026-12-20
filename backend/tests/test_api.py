import pytest
from fastapi.testclient import TestClient
from app.main import create_app


@pytest.fixture
def client_factory(tmp_path):
    clients = []

    def make_client():
        app = create_app(
            database_url="sqlite:///" + str(tmp_path / "test.db"),
            secret_key="unit-test-secret-key-long-enough-123456",
            admin_user_ids={"1"},
        )
        client = TestClient(app)
        client.__enter__()
        clients.append(client)
        return client

    yield make_client
    for client in clients:
        client.__exit__(None, None, None)


def csrf(client):
    return client.get("/api/csrf").json()["csrf_token"]


def signup(client, email, token):
    return client.post(
        "/api/auth/register",
        headers={"X-CSRF-Token": token},
        json={"email": email, "password": "a-long-test-password-123"},
    )


def test_health_and_headers(client_factory):
    response = client_factory().get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.headers["x-frame-options"] == "DENY"


def test_csrf_and_password_policy(client_factory):
    client = client_factory()
    token = csrf(client)
    assert signup(client, "user@example.com", "bad").status_code == 403
    response = client.post(
        "/api/auth/register",
        headers={"X-CSRF-Token": token},
        json={"email": "user@example.com", "password": "short"},
    )
    assert response.status_code == 422


def test_user_can_create_case(client_factory):
    client = client_factory()
    token = csrf(client)
    assert signup(client, "user@example.com", token).status_code == 201
    response = client.post(
        "/api/cases",
        headers={"X-CSRF-Token": token},
        json={
            "title": "Unexpected transfer",
            "category": "unauthorized",
            "description": "A transfer appeared that I did not authorize.",
            "amount_minor": 250000,
        },
    )
    assert response.status_code == 201
    assert len(client.get("/api/cases").json()["cases"]) == 1


def test_users_cannot_read_each_others_cases(client_factory):
    client_a = client_factory()
    token_a = csrf(client_a)
    signup(client_a, "a@example.com", token_a)
    client_a.post(
        "/api/cases",
        headers={"X-CSRF-Token": token_a},
        json={
            "title": "Private case",
            "category": "scam",
            "description": "I need to document a suspected scam transfer.",
        },
    )
    client_b = client_factory()
    token_b = csrf(client_b)
    signup(client_b, "b@example.com", token_b)
    assert client_b.get("/api/cases").json()["cases"] == []


def test_admin_catalogue_and_audit(client_factory):
    client = client_factory()
    token = csrf(client)
    signup(client, "admin@example.com", token)
    response = client.post(
        "/api/products",
        headers={"X-CSRF-Token": token},
        json={"name": "Digital guide", "price_minor": 500},
    )
    assert response.status_code == 201
    assert len(client.get("/api/admin/audit").json()["events"]) >= 2


def test_order_request_does_not_charge(client_factory):
    client = client_factory()
    token = csrf(client)
    signup(client, "admin@example.com", token)
    product = client.post(
        "/api/products",
        headers={"X-CSRF-Token": token},
        json={"name": "Digital guide", "price_minor": 500},
    ).json()["product"]
    order = client.post(
        "/api/orders",
        headers={"X-CSRF-Token": token},
        json={"product_id": product["id"], "quantity": 2},
    )
    assert order.status_code == 201
    assert order.json()["order"]["payment_status"] == "not_paid"
    assert "No payment was collected" in order.json()["notice"]


def test_private_api_requires_auth(client_factory):
    assert client_factory().get("/api/cases").status_code == 401


def test_production_fails_closed_without_secure_cookie(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("ALLOWED_HOSTS", "example.com")
    with pytest.raises(RuntimeError, match="COOKIE_SECURE=true"):
        create_app(secret_key="production-secret-key-long-enough-123456")


def test_production_fails_closed_without_host_allowlist(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.delenv("ALLOWED_HOSTS", raising=False)
    with pytest.raises(RuntimeError, match="ALLOWED_HOSTS"):
        create_app(secret_key="production-secret-key-long-enough-123456")


def test_savings_goals_are_persistent_and_owner_scoped(client_factory):
    client_a = client_factory()
    token_a = csrf(client_a)
    signup(client_a, "saver-a@example.com", token_a)
    created = client_a.post(
        "/api/savings-goals", headers={"X-CSRF-Token": token_a},
        json={"title": "Emergency fund", "target_minor": 100000, "current_minor": 1000},
    )
    assert created.status_code == 201
    goal = created.json()["goal"]
    assert goal["progress_percent"] == 1
    updated = client_a.patch(
        f"/api/savings-goals/{goal['id']}", headers={"X-CSRF-Token": token_a},
        json={"current_minor": 25000},
    )
    assert updated.status_code == 200
    assert updated.json()["goal"]["progress_percent"] == 25
    client_b = client_factory()
    token_b = csrf(client_b)
    signup(client_b, "saver-b@example.com", token_b)
    assert client_b.get("/api/savings-goals").json()["goals"] == []
    assert client_b.patch(
        f"/api/savings-goals/{goal['id']}", headers={"X-CSRF-Token": token_b},
        json={"current_minor": 30000},
    ).status_code == 404


def test_savings_goal_cannot_exceed_target(client_factory):
    client = client_factory()
    token = csrf(client)
    signup(client, "saver@example.com", token)
    goal = client.post(
        "/api/savings-goals", headers={"X-CSRF-Token": token},
        json={"title": "Travel", "target_minor": 1000},
    ).json()["goal"]
    response = client.patch(
        f"/api/savings-goals/{goal['id']}", headers={"X-CSRF-Token": token},
        json={"current_minor": 1001},
    )
    assert response.status_code == 422


def test_admin_dashboard_is_forbidden_to_regular_users(client_factory):
    client = client_factory()
    token = csrf(client)
    signup(client, "configured-admin@example.com", token)  # fixture grants admin only to user id 1
    client.post("/api/auth/logout", headers={"X-CSRF-Token": token})
    regular_token = csrf(client)
    signup(client, "regular@example.com", regular_token)
    assert client.get("/api/admin/overview").status_code == 403


def test_savings_goal_initial_progress_cannot_exceed_target(client_factory):
    client = client_factory()
    token = csrf(client)
    signup(client, "saver-initial@example.com", token)
    response = client.post(
        "/api/savings-goals", headers={"X-CSRF-Token": token},
        json={"title": "Reserve", "target_minor": 100, "current_minor": 101},
    )
    assert response.status_code == 422


def test_logout_revokes_server_side_session(client_factory):
    client = client_factory()
    token = csrf(client)
    assert signup(client, "session@example.com", token).status_code == 201
    assert client.get("/api/me").status_code == 200
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": token}).status_code == 200
    assert client.get("/api/me").status_code == 401


def test_admin_dashboard_and_case_status_work_for_configured_admin(client_factory):
    client = client_factory()
    token = csrf(client)
    signup(client, "admin-dashboard@example.com", token)
    created = client.post(
        "/api/cases", headers={"X-CSRF-Token": token},
        json={
            "title": "Admin review case",
            "category": "other",
            "description": "A documented case for the administrator queue.",
        },
    )
    assert created.status_code == 201
    case_id = created.json()["case"]["id"]
    overview = client.get("/api/admin/overview")
    assert overview.status_code == 200
    assert overview.json()["total_cases"] == 1
    assert client.patch(
        f"/api/cases/{case_id}/status", headers={"X-CSRF-Token": token},
        json={"status": "reviewing"},
    ).json()["case"]["status"] == "reviewing"
