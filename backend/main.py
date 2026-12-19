import os, json, hashlib, hmac, sqlite3
from datetime import datetime, timezone
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

DB_PATH=os.getenv("TRUSTTRACE_DB","/tmp/trusttrace.db")
API_TOKEN=os.getenv("TRUSTTRACE_API_TOKEN","")
MAX_AGE=int(os.getenv("MAX_EVIDENCE_AGE_SECONDS","300"))
app=FastAPI(title="TrustTrace Evidence Verification API",version="1.0.0")
app.add_middleware(CORSMiddleware,allow_origins=os.getenv("CORS_ORIGINS","*").split(","),allow_methods=["GET","POST"],allow_headers=["Authorization","Content-Type"])

def db():
 c=sqlite3.connect(DB_PATH); c.row_factory=sqlite3.Row
 c.execute("""CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY,device_id TEXT,received_at TEXT,captured_at TEXT,nonce TEXT UNIQUE,digest TEXT,score INTEGER,decision TEXT,evidence_json TEXT)""")
 c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE,password_hash TEXT,role TEXT NOT NULL,verified INTEGER NOT NULL DEFAULT 0,otp_hash TEXT,otp_expires TEXT,otp_attempts INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL)")
 c.execute("CREATE TABLE IF NOT EXISTS user_sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER,expires_at TEXT,created_at TEXT)")
 c.execute("CREATE TABLE IF NOT EXISTS user_audit(id INTEGER PRIMARY KEY,user_id INTEGER,event TEXT,created_at TEXT)")
 return c

class Evidence(BaseModel):
 device_id:str=Field(min_length=1,max_length=120)
 captured_at:datetime
 nonce:str=Field(min_length=20,max_length=120)
 platform:str="Windows"
 checks:dict[str,bool]
 details:dict={}

def auth(header):
 if not API_TOKEN: raise HTTPException(503,"Server not configured: set TRUSTTRACE_API_TOKEN.")
 if not header or not hmac.compare_digest(header,"Bearer "+API_TOKEN): raise HTTPException(401,"Invalid device token.")

@app.get("/health")
def health(): return {"status":"ok","service":"TrustTrace API","time":datetime.now(timezone.utc).isoformat()}

@app.get("/api/v1/dashboard")
def dashboard():
 c=db(); rows=c.execute("SELECT id,device_id,received_at,captured_at,digest,score,decision,evidence_json FROM evidence ORDER BY id DESC LIMIT 30").fetchall(); c.close()
 latest=[]
 for row in rows:
  item=dict(row)
  try:
   evidence=json.loads(item.pop("evidence_json") or "{}")
   item["checks"]=evidence.get("checks",{})
   item["details"]=evidence.get("details",{})
   item["platform"]=evidence.get("platform","unknown")
  except (TypeError,ValueError):
   item["checks"]={}; item["details"]={}; item["platform"]="unknown"
  latest.append(item)
 return {"count":len(latest),"latest":latest}

@app.post("/api/v1/evidence")
def submit(p:Evidence,authorization:str|None=Header(default=None)):
 auth(authorization); now=datetime.now(timezone.utc); captured=p.captured_at
 if captured.tzinfo is None: captured=captured.replace(tzinfo=timezone.utc)
 age=(now-captured.astimezone(timezone.utc)).total_seconds()
 if age < -60 or age > MAX_AGE: raise HTTPException(422,"Evidence timestamp outside freshness window.")
 if len(p.checks)<4: raise HTTPException(422,"Evidence incomplete.")
 canonical=json.dumps(p.model_dump(mode="json"),sort_keys=True,separators=(",",":")).encode()
 digest=hashlib.sha256(canonical).hexdigest()
 score=round(sum(bool(v) for v in p.checks.values())/len(p.checks)*100)
 decision="ALLOW" if all(p.checks.values()) else "REVIEW"
 c=db()
 try:
  cur=c.execute("INSERT INTO evidence(device_id,received_at,captured_at,nonce,digest,score,decision,evidence_json) VALUES(?,?,?,?,?,?,?,?,?)".replace("?,?,?,?,?,?,?,?,?","?,?,?,?,?,?,?,?"),(p.device_id,now.isoformat(),captured.isoformat(),p.nonce,digest,score,decision,canonical.decode()))
  c.commit(); rid=cur.lastrowid
 except sqlite3.IntegrityError:
  c.close(); raise HTTPException(409,"Replay detected: nonce already submitted.")
 c.close()
 return {"record_id":rid,"device_id":p.device_id,"sha256":digest,"score":score,"decision":decision,"verified_at":now.isoformat(),"freshness_seconds":int(age),"checks_received":len(p.checks)}

# Email OTP identity verification and role-based accounts.
import re, secrets, smtplib
from email.message import EmailMessage
from datetime import timedelta
ADMINS={v.strip().lower() for v in os.getenv("TRUSTTRACE_ADMIN_EMAILS","").split(",") if v.strip()}
class RegisterInput(BaseModel):
 email:str
 password:str=Field(min_length=12,max_length=128)
class LoginInput(BaseModel):
 email:str
 password:str
class VerifyInput(BaseModel):
 email:str
 code:str=Field(min_length=6,max_length=6)
def norm_email(v):
 v=v.strip().lower()
 if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+",v): raise HTTPException(422,"Invalid email address.")
 return v
def pw_hash(p,s=None):
 s=s or secrets.token_bytes(16)
 return s.hex()+":"+hashlib.pbkdf2_hmac("sha256",p.encode(),s,310000).hex()
def pw_ok(p,stored):
 try:
  s,d=stored.split(":")
  return hmac.compare_digest(pw_hash(p,bytes.fromhex(s)).split(":")[1],d)
 except Exception: return False
def send_code(email,code):
 host=os.getenv("SMTP_HOST"); user=os.getenv("SMTP_USER"); secret=os.getenv("SMTP_PASSWORD"); sender=os.getenv("SMTP_FROM",user or "")
 if not all([host,user,secret,sender]): raise HTTPException(503,"Configure SMTP_HOST, SMTP_USER, SMTP_PASSWORD and SMTP_FROM in Render before enabling email verification.")
 msg=EmailMessage(); msg["Subject"]="TrustTrace email verification"; msg["From"]=sender; msg["To"]=email
 msg.set_content("Your TrustTrace verification code is %s. It expires in 10 minutes."%code)
 try:
  with smtplib.SMTP(host,int(os.getenv("SMTP_PORT","587")),timeout=15) as s:
   s.starttls(); s.login(user,secret); s.send_message(msg)
 except Exception: raise HTTPException(502,"Email delivery failed. Check SMTP settings.")
def new_code(c,uid,email):
 code="%06d"%secrets.randbelow(1000000); exp=(datetime.now(timezone.utc)+timedelta(minutes=10)).isoformat()
 c.execute("UPDATE users SET otp_hash=?,otp_expires=?,otp_attempts=0 WHERE id=?",(hashlib.sha256(code.encode()).hexdigest(),exp,uid)); c.commit()
 send_code(email,code)
def get_user(auth):
 if not auth or not auth.startswith("Bearer "): raise HTTPException(401,"Sign in required.")
 raw=auth[7:].strip(); c=db()
 r=c.execute("SELECT u.id,u.email,u.role,s.expires_at FROM user_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",(hashlib.sha256(raw.encode()).hexdigest(),)).fetchone(); c.close()
 if not r or datetime.fromisoformat(r["expires_at"])<datetime.now(timezone.utc): raise HTTPException(401,"Invalid or expired session.")
 return dict(r)
@app.post("/api/v1/auth/register")
def auth_register(p:RegisterInput):
 email=norm_email(p.email)
 if not re.search(r"[A-Z]",p.password) or not re.search(r"[a-z]",p.password) or not re.search(r"\d",p.password): raise HTTPException(422,"Password needs uppercase, lowercase and a number.")
 c=db()
 if c.execute("SELECT id FROM users WHERE email=?",(email,)).fetchone(): c.close(); raise HTTPException(409,"Account already exists.")
 role="admin" if email in ADMINS else "user"
 cur=c.execute("INSERT INTO users(email,password_hash,role,created_at) VALUES(?,?,?,?)",(email,pw_hash(p.password),role,datetime.now(timezone.utc).isoformat())); uid=cur.lastrowid
 try: new_code(c,uid,email)
 except Exception: c.execute("DELETE FROM users WHERE id=?",(uid,)); c.commit(); c.close(); raise
 c.execute("INSERT INTO user_audit(user_id,event,created_at) VALUES(?,?,?)",(uid,"registration_started",datetime.now(timezone.utc).isoformat())); c.commit(); c.close()
 return {"status":"verification_sent","email":email,"expires_in_minutes":10}
@app.post("/api/v1/auth/login")
def auth_login(p:LoginInput):
 email=norm_email(p.email); c=db(); r=c.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
 if not r or not pw_ok(p.password,r["password_hash"]): c.close(); raise HTTPException(401,"Invalid email or password.")
 if not r["verified"]:
  try: new_code(c,r["id"],email)
  except Exception: c.close(); raise
  c.close(); return {"status":"verification_sent","email":email,"expires_in_minutes":10}
 try: new_code(c,r["id"],email)
 except Exception: c.close(); raise
 c.close(); return {"status":"otp_required","email":email,"expires_in_minutes":10}
@app.post("/api/v1/auth/verify-otp")
def auth_verify(p:VerifyInput):
 email=norm_email(p.email); c=db(); r=c.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
 if not r or not r["otp_hash"] or not r["otp_expires"]: c.close(); raise HTTPException(400,"No active code. Sign in again.")
 if r["otp_attempts"]>=5 or datetime.fromisoformat(r["otp_expires"])<datetime.now(timezone.utc): c.close(); raise HTTPException(400,"Code expired or attempts exceeded.")
 if not hmac.compare_digest(hashlib.sha256(p.code.encode()).hexdigest(),r["otp_hash"]):
  c.execute("UPDATE users SET otp_attempts=otp_attempts+1 WHERE id=?",(r["id"],)); c.commit(); c.close(); raise HTTPException(401,"Incorrect code.")
 token=secrets.token_urlsafe(48); now=datetime.now(timezone.utc); exp=(now+timedelta(hours=12)).isoformat()
 c.execute("UPDATE users SET verified=1,otp_hash=NULL,otp_expires=NULL,otp_attempts=0 WHERE id=?",(r["id"],))
 c.execute("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)",(hashlib.sha256(token.encode()).hexdigest(),r["id"],exp,now.isoformat()))
 c.execute("INSERT INTO user_audit(user_id,event,created_at) VALUES(?,?,?)",(r["id"],"email_verified_login",now.isoformat())); c.commit(); c.close()
 return {"access_token":token,"token_type":"bearer","expires_at":exp,"user":{"email":email,"role":r["role"]}}
@app.get("/api/v1/auth/me")
def auth_me(authorization:str|None=Header(default=None)): return {"user":get_user(authorization)}
@app.get("/api/v1/admin/users")
def auth_admin_users(authorization:str|None=Header(default=None)):
 u=get_user(authorization)
 if u["role"]!="admin": raise HTTPException(403,"Admin role required.")
 c=db(); rows=c.execute("SELECT id,email,role,verified,created_at FROM users ORDER BY id DESC LIMIT 100").fetchall(); c.close(); return {"users":[dict(x) for x in rows]}
@app.get("/api/v1/admin/audit")
def auth_admin_audit(authorization:str|None=Header(default=None)):
 u=get_user(authorization)
 if u["role"]!="admin": raise HTTPException(403,"Admin role required.")
 c=db(); rows=c.execute("SELECT a.id,u.email,a.event,a.created_at FROM user_audit a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 100").fetchall(); c.close(); return {"events":[dict(x) for x in rows]}
