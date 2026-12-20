from fastapi.testclient import TestClient
from app.main import create_app

def client_for(tmp_path):
    app=create_app(database_url="sqlite:///"+str(tmp_path/"test.db"),secret_key="unit-test-secret-key-long-enough-123456",admin_emails={"admin@example.com"})
    return TestClient(app)

def csrf(client):
    return client.get("/api/csrf").json()["csrf_token"]

def signup(client,email,token):
    return client.post("/api/auth/register",headers={"X-CSRF-Token":token},json={"email":email,"password":"a-long-test-password-123"})

def test_health_and_headers(tmp_path):
    c=client_for(tmp_path); r=c.get("/api/health")
    assert r.status_code==200 and r.json()["status"]=="ok"
    assert r.headers["x-frame-options"]=="DENY"

def test_csrf_and_password_policy(tmp_path):
    c=client_for(tmp_path); token=csrf(c)
    assert signup(c,"user@example.com","bad").status_code==403
    r=c.post("/api/auth/register",headers={"X-CSRF-Token":token},json={"email":"user@example.com","password":"short"})
    assert r.status_code==422

def test_user_can_create_case(tmp_path):
    c=client_for(tmp_path); token=csrf(c)
    assert signup(c,"user@example.com",token).status_code==201
    r=c.post("/api/cases",headers={"X-CSRF-Token":token},json={"title":"Unexpected transfer","category":"unauthorized","description":"A transfer appeared that I did not authorize.","amount_minor":250000})
    assert r.status_code==201 and len(c.get("/api/cases").json()["cases"])==1

def test_users_cannot_read_each_others_cases(tmp_path):
    a=client_for(tmp_path); ta=csrf(a); signup(a,"a@example.com",ta)
    a.post("/api/cases",headers={"X-CSRF-Token":ta},json={"title":"Private case","category":"scam","description":"I need to document a suspected scam transfer."})
    b=client_for(tmp_path); tb=csrf(b); signup(b,"b@example.com",tb)
    assert b.get("/api/cases").json()["cases"]==[]

def test_admin_catalogue_and_audit(tmp_path):
    c=client_for(tmp_path); token=csrf(c); signup(c,"admin@example.com",token)
    r=c.post("/api/products",headers={"X-CSRF-Token":token},json={"name":"Digital guide","price_minor":500})
    assert r.status_code==201
    assert len(c.get("/api/admin/audit").json()["events"])>=2

def test_order_request_does_not_charge(tmp_path):
    c=client_for(tmp_path); token=csrf(c); signup(c,"admin@example.com",token)
    p=c.post("/api/products",headers={"X-CSRF-Token":token},json={"name":"Digital guide","price_minor":500}).json()["product"]
    order=c.post("/api/orders",headers={"X-CSRF-Token":token},json={"product_id":p["id"],"quantity":2})
    assert order.status_code==201
    assert order.json()["order"]["payment_status"]=="not_paid"
    assert "No payment was collected" in order.json()["notice"]

def test_private_api_requires_auth(tmp_path):
    assert client_for(tmp_path).get("/api/cases").status_code==401
