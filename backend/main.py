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
