import os, sys, time, json, socket, platform, subprocess, urllib.request, urllib.error
from datetime import datetime, timezone
try:
    import psutil
except ImportError:
    raise SystemExit("Installez les dépendances avec : pip install -r requirements.txt")

SERVER=os.getenv("SENTINEL_SERVER","http://127.0.0.1:8000").rstrip("/")
ENROLL=os.getenv("SENTINEL_ENROLLMENT_TOKEN","local-dev-change-me")
SITE=os.getenv("SENTINEL_SITE","")
INTERVAL=int(os.getenv("SENTINEL_INTERVAL","60"))
STATE=os.path.join(os.path.expanduser("~"),".sentinel-agent.json")

def ts(): return datetime.now(timezone.utc).isoformat()
def request(path,data,token=None):
    raw=json.dumps(data).encode()
    headers={"Content-Type":"application/json"}
    if token: headers["Authorization"]="Bearer "+token
    req=urllib.request.Request(SERVER+path,data=raw,headers=headers,method="POST")
    with urllib.request.urlopen(req,timeout=15) as r: return json.loads(r.read().decode())

def primary_ip():
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("1.1.1.1",80))
        ip=s.getsockname()[0]; s.close(); return ip
    except Exception: return "127.0.0.1"

def interfaces():
    out=[]; macs=[]
    for name,addrs in psutil.net_if_addrs().items():
        entry={"name":name,"addresses":[]}
        for a in addrs:
            if a.family == socket.AF_INET: entry["addresses"].append({"family":"IPv4","address":a.address,"netmask":a.netmask})
            elif a.family == socket.AF_INET6: entry["addresses"].append({"family":"IPv6","address":a.address})
            elif getattr(psutil,"AF_LINK",object()) == a.family and a.address:
                macs.append(a.address)
        if entry["addresses"]: out.append(entry)
    return out,sorted(set(macs))

def listening():
    out=[]
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status == psutil.CONN_LISTEN and c.laddr:
                try: pname=psutil.Process(c.pid).name() if c.pid else "unknown"
                except Exception: pname="unknown"
                out.append({"ip":c.laddr.ip,"port":c.laddr.port,"protocol":"tcp" if c.type==socket.SOCK_STREAM else "udp",
                            "state":"listening","process":pname,"pid":c.pid})
    except (psutil.AccessDenied, OSError): pass
    return out[:1000]

def software():
    items=[]
    if sys.platform=="win32":
        try:
            import winreg
            for hive in (winreg.HKEY_LOCAL_MACHINE,winreg.HKEY_CURRENT_USER):
                for path in (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                             r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
                    try: key=winreg.OpenKey(hive,path)
                    except OSError: continue
                    for i in range(winreg.QueryInfoKey(key)[0]):
                        try:
                            sub=winreg.OpenKey(key,winreg.EnumKey(key,i))
                            name=winreg.QueryValueEx(sub,"DisplayName")[0]
                            try: ver=winreg.QueryValueEx(sub,"DisplayVersion")[0]
                            except OSError: ver=""
                            if name: items.append({"name":str(name)[:200],"version":str(ver)[:80],"source":"windows-registry"})
                        except OSError: pass
        except Exception: pass
    elif sys.platform.startswith("linux"):
        for cmd in (["dpkg-query","-W","-f=${binary:Package}\\t${Version}\\n"],["rpm","-qa","--qf","%{NAME}\\t%{VERSION}-%{RELEASE}\\n"]):
            try:
                p=subprocess.run(cmd,capture_output=True,text=True,timeout=20)
                if p.returncode==0:
                    for line in p.stdout.splitlines()[:3000]:
                        parts=line.split("\t",1)
                        if parts: items.append({"name":parts[0][:200],"version":parts[1][:80] if len(parts)>1 else "","source":cmd[0]})
                    break
            except (FileNotFoundError,subprocess.TimeoutExpired): pass
    return items[:3000]

def recent_events():
    # Collecte volontairement limitée et non intrusive ; les journaux complets nécessitent une politique d'accès dédiée.
    out=[]
    if sys.platform.startswith("linux"):
        try:
            p=subprocess.run(["journalctl","-n","30","--no-pager","-o","short-iso"],capture_output=True,text=True,timeout=8)
            if p.returncode==0:
                for line in p.stdout.splitlines()[-30:]:
                    out.append({"timestamp":ts(),"source":"journald","severity":"info","event_type":"system-log","message":line[:1500]})
        except Exception: pass
    elif sys.platform=="win32":
        try:
            cmd=["wevtutil"," qe","System","/c:20","/rd:true","/f:text"]
            p=subprocess.run(["wevtutil","qe","System","/c:20","/rd:true","/f:text"],capture_output=True,text=True,timeout=8)
            if p.returncode==0:
                for line in p.stdout.splitlines()[:100]:
                    if line.strip(): out.append({"timestamp":ts(),"source":"Windows-System","severity":"info","event_type":"system-log","message":line[:1500]})
        except Exception: pass
    return out[:30]

# Cache local : Ã©vite de solliciter Windows Ã  chaque heartbeat lorsque la localisation est indisponible.
_SENTINEL_LOCATION_CACHE = {"checked_at": 0.0, "data": {}}

def windows_location():
    # Lit la localisation Windows si elle est autorisee et disponible; aucune position n est deduite de l IP.
    global _SENTINEL_LOCATION_CACHE
    if os.name != "nt":
        return {}
    if time.monotonic() - _SENTINEL_LOCATION_CACHE["checked_at"] < 300:
        return dict(_SENTINEL_LOCATION_CACHE["data"])
    powershell = r'''$ErrorActionPreference = 'Stop'
try {
    Add-Type -AssemblyName System.Device -ErrorAction Stop
    $watcher = New-Object System.Device.Location.GeoCoordinateWatcher
    $watcher.Start()
    $limit = (Get-Date).AddSeconds(5)
    while ($watcher.Status -eq 'Initializing' -and (Get-Date) -lt $limit) {
        Start-Sleep -Milliseconds 250
    }
    $location = $watcher.Position.Location
    if ($null -ne $location -and -not $location.IsUnknown) {
        [PSCustomObject]@{
            latitude = [double]$location.Latitude
            longitude = [double]$location.Longitude
            accuracy_m = [double]$location.HorizontalAccuracy
        } | ConvertTo-Json -Compress
    } else {
        Write-Output '{}'
    }
    $watcher.Stop()
} catch {
    Write-Output '{}'
}'''
    found = {}
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", powershell],
            capture_output=True, text=True, timeout=8,
        )
        if completed.returncode == 0 and completed.stdout.strip():
            candidate = json.loads(completed.stdout.strip().splitlines()[-1])
            latitude = float(candidate["latitude"])
            longitude = float(candidate["longitude"])
            if -90 <= latitude <= 90 and -180 <= longitude <= 180:
                found = {
                    "latitude": latitude,
                    "longitude": longitude,
                    "location_accuracy_m": candidate.get("accuracy_m"),
                    "location_source": "windows_geolocation",
                }
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, json.JSONDecodeError):
        found = {}
    _SENTINEL_LOCATION_CACHE = {"checked_at": time.monotonic(), "data": found}
    return dict(found)


def collect():
    interfaces_data,macs=interfaces()
    disk=psutil.disk_usage(os.path.abspath(os.sep)).percent
    boot=psutil.boot_time()
    location=windows_location()
    return {"hostname":socket.gethostname(),"os_name":platform.system(),"os_version":platform.platform(),
            "architecture":platform.machine(),"primary_ip":primary_ip(),"mac_addresses":macs,
            "interfaces":interfaces_data,"hardware":{"processor":platform.processor(),"cpu_count":psutil.cpu_count(),
            "memory_total":psutil.virtual_memory().total,"disk_total":psutil.disk_usage(os.path.abspath(os.sep)).total},
            "software":software(),"listening_ports":listening(),"uptime_seconds":max(0,int(time.time()-boot)),
            "boot_time":boot,"cpu_percent":psutil.cpu_percent(interval=0.5),
            "memory_percent":psutil.virtual_memory().percent,"disk_percent":disk,"site":SITE,
            "latitude":location.get("latitude"),"longitude":location.get("longitude"),
            "location_accuracy_m":location.get("location_accuracy_m"),"location_source":location.get("location_source"),
            "events":recent_events()}

def main():
    token=None
    if os.path.exists(STATE):
        try:
            with open(STATE,encoding="utf-8") as f: token=json.load(f).get("agent_token")
        except Exception: pass
    while True:
        try:
            data=collect()
            if not token:
                resp=request("/api/agent/enroll",{"enrollment_token":ENROLL,**data})
                token=resp["agent_token"]
                with open(STATE,"w",encoding="utf-8") as f: json.dump({"agent_token":token,"asset_id":resp["asset_id"]},f)
                try: os.chmod(STATE,0o600)
                except OSError: pass
                print("SENTINEL : équipement enrôlé",resp["asset_id"])
            else:
                request("/api/agent/heartbeat",{k:data[k] for k in ("hostname","primary_ip","uptime_seconds","boot_time","cpu_percent","memory_percent","disk_percent","listening_ports","events","latitude","longitude","location_accuracy_m","location_source")},token)
                print("SENTINEL : heartbeat envoyé",data["hostname"])
        except urllib.error.HTTPError as e:
            print("Erreur API:",e.code,e.read().decode(errors="ignore")[:300])
            if e.code==401: token=None
        except Exception as e: print("Erreur agent:",repr(e))
        time.sleep(INTERVAL)

if __name__=="__main__": main()
