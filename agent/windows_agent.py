"""Windows endpoint evidence collector for the TrustTrace student proof-of-concept."""
import os, json, uuid, subprocess, platform, socket
from datetime import datetime, timezone
import requests

def ps(command):
 try:
  p=subprocess.run(["powershell","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-Command",command],capture_output=True,text=True,timeout=20,encoding="utf-8",errors="replace")
  return p.stdout.strip()
 except Exception: return ""

def collect():
 firewall=ps("(Get-NetFirewallProfile | Where-Object {$_.Enabled -ne $true} | Measure-Object).Count")
 defender=ps("(Get-MpComputerStatus).AntivirusEnabled")
 hotfix=ps("(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1 -ExpandProperty InstalledOn)")
 bitlocker=ps("(Get-BitLockerVolume | Where-Object {$_.VolumeType -eq 'OperatingSystem'} | Select-Object -First 1 -ExpandProperty ProtectionStatus)")
 ports=ps("(Get-NetTCPConnection -State Listen | Measure-Object).Count")
 certs=ps("(Get-ChildItem Cert:\\LocalMachine\\My | Where-Object {$_.NotAfter -gt (Get-Date).AddDays(30)} | Measure-Object).Count")
 patch_ok=False
 try:
  dt=datetime.strptime(hotfix.split()[0],"%m/%d/%Y").replace(tzinfo=timezone.utc)
  patch_ok=(datetime.now(timezone.utc)-dt).days<=45
 except Exception: pass
 checks={"os_patch_recent":patch_ok,"firewall_enabled":firewall=="0","antivirus_enabled":defender.lower()=="true","disk_encryption_enabled":bitlocker.lower() in ("on","1"),"listening_ports_within_demo_threshold":ports.isdigit() and int(ports)<=30,"machine_certificate_present":certs.isdigit() and int(certs)>0}
 return {"device_id":socket.gethostname(),"captured_at":datetime.now(timezone.utc).isoformat(),"nonce":uuid.uuid4().hex+uuid.uuid4().hex,"platform":platform.platform(),"checks":checks,"details":{"latest_hotfix":hotfix or "unavailable","listening_tcp_ports":ports or "unavailable","note":"Patch-age and port-count checks are illustrative project heuristics."}}

def main():
 base=os.getenv("TRUSTTRACE_API_URL","").rstrip("/"); token=os.getenv("TRUSTTRACE_API_TOKEN","")
 if not base or not token: raise SystemExit("Set TRUSTTRACE_API_URL and TRUSTTRACE_API_TOKEN first.")
 response=requests.post(base+"/api/v1/evidence",json=collect(),headers={"Authorization":"Bearer "+token},timeout=30)
 print("HTTP",response.status_code); print(json.dumps(response.json(),indent=2)); response.raise_for_status()
if __name__=="__main__": main()
