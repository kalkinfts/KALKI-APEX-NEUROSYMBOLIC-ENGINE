from __future__ import annotations
import hashlib, hmac, json, os, secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.staticfiles import StaticFiles
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Integer, String, Text, create_engine, inspect
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

def now():
    return datetime.now(timezone.utc)

class Base(DeclarativeBase):
    pass

class User(Base):
    __tablename__="users"
    id: Mapped[int]=mapped_column(primary_key=True)
    email: Mapped[str]=mapped_column(String(320),unique=True,index=True)
    password_hash: Mapped[str]=mapped_column(String(256))
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)

class Case(Base):
    __tablename__="recovery_cases"
    id: Mapped[int]=mapped_column(primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id"),index=True)
    title: Mapped[str]=mapped_column(String(120))
    category: Mapped[str]=mapped_column(String(40))
    description: Mapped[str]=mapped_column(Text)
    amount_minor: Mapped[int|None]=mapped_column(Integer,nullable=True)
    currency: Mapped[str]=mapped_column(String(3),default="MUR")
    status: Mapped[str]=mapped_column(String(24),default="received")
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)

class Product(Base):
    __tablename__="products"
    id: Mapped[int]=mapped_column(primary_key=True)
    name: Mapped[str]=mapped_column(String(120))
    description: Mapped[str]=mapped_column(Text,default="")
    price_minor: Mapped[int]=mapped_column(Integer)
    currency: Mapped[str]=mapped_column(String(3),default="MUR")
    active: Mapped[bool]=mapped_column(Boolean,default=True)

class Order(Base):
    __tablename__="orders"
    id: Mapped[int]=mapped_column(primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id"),index=True)
    product_id: Mapped[int]=mapped_column(ForeignKey("products.id"))
    quantity: Mapped[int]=mapped_column(Integer)
    total_minor: Mapped[int]=mapped_column(Integer)
    currency: Mapped[str]=mapped_column(String(3))
    status: Mapped[str]=mapped_column(String(24),default="request_received")

class SessionToken(Base):
    __tablename__="session_tokens"
    id: Mapped[int]=mapped_column(primary_key=True)
    token_id: Mapped[str]=mapped_column(String(64),unique=True,index=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id",ondelete="CASCADE"),index=True)
    expires_at: Mapped[int]=mapped_column(Integer)
    revoked_at: Mapped[int|None]=mapped_column(Integer,nullable=True)

class SavingsGoal(Base):
    __tablename__="savings_goals"
    __table_args__=(CheckConstraint("target_minor > 0"),CheckConstraint("current_minor >= 0 AND current_minor <= target_minor"))
    id: Mapped[int]=mapped_column(primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id",ondelete="CASCADE"),index=True)
    title: Mapped[str]=mapped_column(String(120))
    target_minor: Mapped[int]=mapped_column(BigInteger)
    current_minor: Mapped[int]=mapped_column(BigInteger,default=0)
    currency: Mapped[str]=mapped_column(String(3),default="MUR")
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)

class Audit(Base):
    __tablename__="audit_events"
    id: Mapped[int]=mapped_column(primary_key=True)
    actor_id: Mapped[int|None]=mapped_column(Integer,nullable=True)
    event_type: Mapped[str]=mapped_column(String(80))
    resource_id: Mapped[str]=mapped_column(String(80))
    details: Mapped[str]=mapped_column(Text,default="{}")
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)

class Register(BaseModel):
    model_config=ConfigDict(str_strip_whitespace=True)
    email: str=Field(min_length=5,max_length=320)
    password: str=Field(min_length=12,max_length=128)

class Login(BaseModel):
    model_config=ConfigDict(str_strip_whitespace=True)
    email: str=Field(min_length=5,max_length=320)
    password: str=Field(min_length=1,max_length=128)

class CaseInput(BaseModel):
    model_config=ConfigDict(str_strip_whitespace=True)
    title: str=Field(min_length=4,max_length=120)
    category: str=Field(pattern="^(scam|unauthorized|failed_transfer|merchant_dispute|other)$")
    description: str=Field(min_length=20,max_length=4000)
    amount_minor: int|None=Field(default=None,ge=0,le=1000000000000)
    currency: str=Field(default="MUR",pattern="^[A-Z]{3}$")

class ProductInput(BaseModel):
    model_config=ConfigDict(str_strip_whitespace=True)
    name: str=Field(min_length=2,max_length=120)
    description: str=Field(default="",max_length=2000)
    price_minor: int=Field(ge=0,le=1000000000000)
    currency: str=Field(default="MUR",pattern="^[A-Z]{3}$")

class OrderInput(BaseModel):
    product_id: int=Field(gt=0)
    quantity: int=Field(ge=1,le=20)

class SavingsGoalInput(BaseModel):
    model_config=ConfigDict(str_strip_whitespace=True)
    title: str=Field(min_length=2,max_length=120)
    target_minor: int=Field(gt=0,le=1000000000000)
    current_minor: int=Field(default=0,ge=0,le=1000000000000)
    currency: str=Field(default="MUR",pattern="^[A-Z]{3}$")

class SavingsGoalProgress(BaseModel):
    current_minor: int=Field(ge=0,le=1000000000000)

class CaseStatusInput(BaseModel):
    status: str=Field(pattern="^(received|reviewing|submitted_to_provider|resolved|closed)$")

def hash_password(value):
    salt=secrets.token_bytes(16)
    digest=hashlib.scrypt(value.encode(),salt=salt,n=2**14,r=8,p=1)
    return salt.hex()+"$"+digest.hex()

def verify_password(value, stored):
    try:
        salt,digest=stored.split("$",1)
        actual=hashlib.scrypt(value.encode(),salt=bytes.fromhex(salt),n=2**14,r=8,p=1).hex()
        return hmac.compare_digest(actual,digest)
    except (ValueError,TypeError):
        return False

def create_app(database_url=None,secret_key=None,admin_user_ids=None):
    env=os.getenv("APP_ENV","development").lower()
    secret=secret_key or os.getenv("APP_SECRET_KEY","")
    if not secret and env=="production":
        raise RuntimeError("APP_SECRET_KEY is required in production.")
    secret=secret or "local-development-only-change-before-deployment"
    if env=="production" and len(secret)<32:
        raise RuntimeError("APP_SECRET_KEY must be at least 32 characters.")
    url=database_url or os.getenv("DATABASE_URL","sqlite:///./infinity_fused.db")
    if env=="production" and not url.startswith(("postgresql://","postgresql+")):
        raise RuntimeError("A PostgreSQL DATABASE_URL is required in production.")
    engine=create_engine(url,connect_args={"check_same_thread":False} if url.startswith("sqlite") else {},pool_pre_ping=True)
    SessionLocal=sessionmaker(bind=engine,autoflush=False,expire_on_commit=False)
    signer=URLSafeTimedSerializer(secret,salt="infinity-fused-session-v1")
    admin_ids={str(x).strip() for x in (admin_user_ids if admin_user_ids is not None else os.getenv('ADMIN_USER_IDS','').split(',')) if str(x).strip()}
    if env=="production" and not admin_ids:
        raise RuntimeError("ADMIN_USER_IDS must contain an administrator ID verified out-of-band.")
    secure=os.getenv("COOKIE_SECURE","false").lower()=="true"
    if env=="production" and not secure:
        raise RuntimeError("COOKIE_SECURE=true is required in production.")
    session_name="__Host-infinity_session" if secure else "infinity_session"
    csrf_name="__Host-infinity_csrf" if secure else "infinity_csrf"

    @asynccontextmanager
    async def lifespan(app):
        if env=="production":
            existing=set(inspect(engine).get_table_names())
            required={table.name for table in Base.metadata.sorted_tables}
            missing=sorted(required-existing)
            if missing:
                raise RuntimeError("Production database migrations are incomplete; missing tables: "+", ".join(missing))
        else:
            Base.metadata.create_all(engine)
        yield
        engine.dispose()

    app=FastAPI(title="INFINITY FUSED API",version="0.1.0",docs_url=None if env=="production" else "/api/docs",redoc_url=None,lifespan=lifespan)
    app.state.engine=engine
    hosts=[x.strip() for x in os.getenv("ALLOWED_HOSTS","").split(",") if x.strip()]
    if env=="production" and not hosts:
        raise RuntimeError("ALLOWED_HOSTS must be configured in production.")
    if hosts:
        app.add_middleware(TrustedHostMiddleware,allowed_hosts=hosts)

    def db_dep() -> Generator[Session,None,None]:
        db=SessionLocal()
        try:
            yield db
        finally:
            db.close()

    def user_dep(request:Request,db:Session=Depends(db_dep)):
        token=request.cookies.get(session_name)
        if not token:
            raise HTTPException(401,"Sign in required.")
        try:
            payload=signer.loads(token,max_age=43200)
            record=db.query(SessionToken).filter(SessionToken.token_id==payload["sid"]).first()
            if record is None or record.revoked_at is not None or record.expires_at<=int(datetime.now(timezone.utc).timestamp()):
                raise BadSignature("Session is revoked or expired.")
            user=db.get(User,int(payload["uid"]))
            if user is None or record.user_id!=user.id:
                user=None
        except (BadSignature,SignatureExpired,KeyError,TypeError,ValueError):
            user=None
        if user is None:
            raise HTTPException(401,"Session expired. Sign in again.")
        return user

    def admin_dep(user=Depends(user_dep)):
        if str(user.id) not in admin_ids:
            raise HTTPException(403,"Administrator access required.")
        return user

    def csrf_dep(request:Request,x_csrf_token:str|None=Header(default=None,alias="X-CSRF-Token")):
        cookie=request.cookies.get(csrf_name)
        if not cookie or not x_csrf_token or not hmac.compare_digest(cookie,x_csrf_token):
            raise HTTPException(403,"CSRF validation failed.")

    def audit(db,actor,event,resource,details=None):
        db.add(Audit(actor_id=actor,event_type=event,resource_id=str(resource),details=json.dumps(details or {},sort_keys=True)))

    def email_clean(value):
        value=value.strip().lower()
        if value.count("@")!=1 or "." not in value.rsplit("@",1)[-1]:
            raise HTTPException(422,"Enter a valid email address.")
        return value

    def user_json(u):
        return {"id":u.id,"email":u.email,"is_admin":str(u.id) in admin_ids}

    def case_json(c):
        return {"id":c.id,"title":c.title,"category":c.category,"description":c.description,"amount_minor":c.amount_minor,"currency":c.currency,"status":c.status,"created_at":c.created_at.isoformat()}

    def product_json(p):
        return {"id":p.id,"name":p.name,"description":p.description,"price_minor":p.price_minor,"currency":p.currency}

    def goal_json(g):
        return {"id":g.id,"title":g.title,"target_minor":g.target_minor,"current_minor":g.current_minor,"currency":g.currency,"created_at":g.created_at.isoformat(),"progress_percent":min(100,round(g.current_minor/g.target_minor*100))}

    @app.middleware("http")
    async def headers(request,call_next):
        response=await call_next(request)
        response.headers.update({"X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"strict-origin-when-cross-origin","Permissions-Policy":"camera=(), microphone=(), geolocation=()","Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'","Cache-Control":"no-store" if request.url.path.startswith("/api/") else "no-cache","X-Permitted-Cross-Domain-Policies":"none","Cross-Origin-Opener-Policy":"same-origin","Cross-Origin-Resource-Policy":"same-origin"})
        if env=="production": response.headers["Strict-Transport-Security"]="max-age=31536000; includeSubDomains"
        return response

    def set_session(response,user,db):
        issued=int(datetime.now(timezone.utc).timestamp())
        token_id=secrets.token_urlsafe(32)
        db.add(SessionToken(token_id=token_id,user_id=user.id,expires_at=issued+43200))
        db.commit()
        response.set_cookie(session_name,signer.dumps({"uid":user.id,"sid":token_id}),max_age=43200,httponly=True,secure=secure,samesite="lax",path="/")

    @app.get("/api/health")
    def health():
        return {"status":"ok","service":"infinity-fused-api","version":"0.1.0"}

    @app.get("/api/csrf")
    def issue_csrf(response:Response):
        token=secrets.token_urlsafe(32)
        response.set_cookie(csrf_name,token,max_age=43200,httponly=False,secure=secure,samesite="lax",path="/")
        return {"csrf_token":token}

    @app.post("/api/auth/register",status_code=201,dependencies=[Depends(csrf_dep)])
    def register(data:Register,response:Response,db:Session=Depends(db_dep)):
        email=email_clean(data.email)
        if db.query(User).filter(User.email==email).first():
            raise HTTPException(409,"Account already exists.")
        u=User(email=email,password_hash=hash_password(data.password))
        db.add(u); db.flush(); audit(db,u.id,"account.created","user",{})
        db.commit(); set_session(response,u,db)
        return {"user":user_json(u)}

    @app.post("/api/auth/login",dependencies=[Depends(csrf_dep)])
    def login(data:Login,response:Response,db:Session=Depends(db_dep)):
        email=email_clean(data.email)
        u=db.query(User).filter(User.email==email).first()
        if u is None or not verify_password(data.password,u.password_hash):
            raise HTTPException(401,"Email or password is incorrect.")
        audit(db,u.id,"account.signed_in","user",{}); db.commit(); set_session(response,u,db)
        return {"user":user_json(u)}

    @app.post("/api/auth/logout",dependencies=[Depends(csrf_dep)])
    def logout(request:Request,response:Response,user=Depends(user_dep),db:Session=Depends(db_dep)):
        token=request.cookies.get(session_name)
        try:
            payload=signer.loads(token,max_age=43200)
            record=db.query(SessionToken).filter(SessionToken.token_id==payload["sid"],SessionToken.user_id==user.id).first()
            if record is not None: record.revoked_at=int(datetime.now(timezone.utc).timestamp())
        except (BadSignature,SignatureExpired,KeyError,TypeError,ValueError):
            pass
        audit(db,user.id,"account.signed_out","user",{}); db.commit()
        response.delete_cookie(session_name,path="/",secure=secure,httponly=True,samesite="lax")
        return {"ok":True}

    @app.get("/api/me")
    def me(user=Depends(user_dep)):
        return {"user":user_json(user)}

    @app.get("/api/cases")
    def cases(user=Depends(user_dep),db:Session=Depends(db_dep)):
        q=db.query(Case)
        if str(user.id) not in admin_ids: q=q.filter(Case.user_id==user.id)
        return {"cases":[case_json(x) for x in q.order_by(Case.id.desc()).limit(100).all()]}

    @app.post("/api/cases",status_code=201,dependencies=[Depends(csrf_dep)])
    def create_case(data:CaseInput,user=Depends(user_dep),db:Session=Depends(db_dep)):
        item=Case(user_id=user.id,**data.model_dump())
        db.add(item); db.flush(); audit(db,user.id,"recovery_case.created",item.id,{"category":item.category})
        db.commit(); db.refresh(item)
        return {"case":case_json(item)}

    @app.patch("/api/cases/{case_id}/status",dependencies=[Depends(csrf_dep)])
    def case_status(case_id:int,data:CaseStatusInput,user=Depends(admin_dep),db:Session=Depends(db_dep)):
        state=data.status
        item=db.get(Case,case_id)
        if item is None: raise HTTPException(404,"Case not found.")
        previous=item.status; item.status=state
        audit(db,user.id,"recovery_case.status_changed",item.id,{"from":previous,"to":state})
        db.commit(); db.refresh(item)
        return {"case":case_json(item)}

    @app.get("/api/products")
    def products(db:Session=Depends(db_dep)):
        return {"products":[product_json(x) for x in db.query(Product).filter(Product.active.is_(True)).order_by(Product.id.desc()).limit(100).all()]}

    @app.post("/api/products",status_code=201,dependencies=[Depends(csrf_dep)])
    def create_product(data:ProductInput,user=Depends(admin_dep),db:Session=Depends(db_dep)):
        item=Product(**data.model_dump()); db.add(item); db.flush()
        audit(db,user.id,"product.created",item.id,{})
        db.commit(); db.refresh(item)
        return {"product":product_json(item)}

    @app.post("/api/orders",status_code=201,dependencies=[Depends(csrf_dep)])
    def create_order(data:OrderInput,user=Depends(user_dep),db:Session=Depends(db_dep)):
        product=db.get(Product,data.product_id)
        if product is None or not product.active: raise HTTPException(404,"Product not available.")
        order=Order(user_id=user.id,product_id=product.id,quantity=data.quantity,total_minor=product.price_minor*data.quantity,currency=product.currency)
        db.add(order); db.flush(); audit(db,user.id,"order.requested",order.id,{"product_id":product.id,"quantity":data.quantity})
        db.commit()
        return {"order":{"id":order.id,"product_id":order.product_id,"quantity":order.quantity,"total_minor":order.total_minor,"currency":order.currency,"status":order.status,"payment_status":"not_paid"},"notice":"Order request only. No payment was collected."}

    @app.get("/api/orders")
    def orders(user=Depends(user_dep),db:Session=Depends(db_dep)):
        q=db.query(Order)
        if str(user.id) not in admin_ids: q=q.filter(Order.user_id==user.id)
        return {"orders":[{"id":x.id,"product_id":x.product_id,"quantity":x.quantity,"total_minor":x.total_minor,"currency":x.currency,"status":x.status,"payment_status":"not_paid"} for x in q.order_by(Order.id.desc()).limit(100).all()]}

    @app.get("/api/savings-goals")
    def savings_goals(user=Depends(user_dep),db:Session=Depends(db_dep)):
        items=db.query(SavingsGoal).filter(SavingsGoal.user_id==user.id).order_by(SavingsGoal.id.desc()).limit(100).all()
        return {"goals":[goal_json(x) for x in items]}

    @app.post("/api/savings-goals",status_code=201,dependencies=[Depends(csrf_dep)])
    def create_savings_goal(data:SavingsGoalInput,user=Depends(user_dep),db:Session=Depends(db_dep)):
        if data.current_minor>data.target_minor:
            raise HTTPException(422,"Current savings cannot exceed the target.")
        item=SavingsGoal(user_id=user.id,**data.model_dump())
        db.add(item); db.flush(); audit(db,user.id,"savings_goal.created",item.id,{})
        db.commit(); db.refresh(item)
        return {"goal":goal_json(item)}

    @app.patch("/api/savings-goals/{goal_id}",dependencies=[Depends(csrf_dep)])
    def update_savings_goal(goal_id:int,data:SavingsGoalProgress,user=Depends(user_dep),db:Session=Depends(db_dep)):
        item=db.query(SavingsGoal).filter(SavingsGoal.id==goal_id,SavingsGoal.user_id==user.id).first()
        if item is None: raise HTTPException(404,"Savings goal not found.")
        if data.current_minor>item.target_minor: raise HTTPException(422,"Progress cannot exceed the target.")
        item.current_minor=data.current_minor
        audit(db,user.id,"savings_goal.progress_updated",item.id,{"current_minor":item.current_minor})
        db.commit(); db.refresh(item)
        return {"goal":goal_json(item)}

    @app.delete("/api/savings-goals/{goal_id}",status_code=204,dependencies=[Depends(csrf_dep)])
    def delete_savings_goal(goal_id:int,user=Depends(user_dep),db:Session=Depends(db_dep)):
        item=db.query(SavingsGoal).filter(SavingsGoal.id==goal_id,SavingsGoal.user_id==user.id).first()
        if item is None: raise HTTPException(404,"Savings goal not found.")
        audit(db,user.id,"savings_goal.deleted",item.id,{})
        db.delete(item); db.commit()
        return Response(status_code=204)

    @app.get("/api/admin/overview")
    def admin_overview(_:User=Depends(admin_dep),db:Session=Depends(db_dep)):
        return {"users":db.query(User).count(),"open_cases":db.query(Case).filter(Case.status.notin_(["resolved","closed"])).count(),"total_cases":db.query(Case).count(),"orders":db.query(Order).count(),"products":db.query(Product).count(),"savings_goals":db.query(SavingsGoal).count()}

    @app.get("/api/admin/cases")
    def admin_cases(_:User=Depends(admin_dep),db:Session=Depends(db_dep)):
        items=db.query(Case).order_by(Case.id.desc()).limit(200).all()
        return {"cases":[{**case_json(x),"owner_id":x.user_id} for x in items]}

    @app.get("/api/admin/orders")
    def admin_orders(_:User=Depends(admin_dep),db:Session=Depends(db_dep)):
        items=db.query(Order).order_by(Order.id.desc()).limit(200).all()
        return {"orders":[{"id":x.id,"user_id":x.user_id,"product_id":x.product_id,"quantity":x.quantity,"total_minor":x.total_minor,"currency":x.currency,"status":x.status,"payment_status":"not_paid"} for x in items]}

    @app.get("/api/admin/audit")
    def audit_events(_:User=Depends(admin_dep),db:Session=Depends(db_dep)):
        return {"events":[{"id":x.id,"actor_id":x.actor_id,"event_type":x.event_type,"resource_id":x.resource_id,"details":json.loads(x.details),"created_at":x.created_at.isoformat()} for x in db.query(Audit).order_by(Audit.id.desc()).limit(200).all()]}

    frontend=Path(__file__).resolve().parents[2]/"frontend"
    if frontend.is_dir(): app.mount("/",StaticFiles(directory=frontend,html=True),name="frontend")
    return app

app=create_app()
