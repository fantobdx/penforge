"""Sondes système : connexions TCP et processus, lus dans un container ou localement.

Chaque sonde reçoit `run(argv) -> (code_retour, sortie)` : `exec_run` d'un container Docker
pour la page système du web, ou `local_run` pour le serveur MCP du worker.
"""
import json
import socket as _socket
import subprocess


_TCP_STATES_HEX = {
    "01": "ESTAB", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
    "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
    "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}

_PROBE_PY = (
    "import os,socket,json\n"
    "def h4(h):return socket.inet_ntop(socket.AF_INET,bytes.fromhex(h)[::-1])\n"
    "def h6(h):\n"
    " b=bytes.fromhex(h);b=b[0:4][::-1]+b[4:8][::-1]+b[8:12][::-1]+b[12:16][::-1]\n"
    " ip=socket.inet_ntop(socket.AF_INET6,b);return ip[7:]if ip.startswith('::ffff:')else ip\n"
    "ST={'01':'ESTAB','02':'SYN_SENT','03':'SYN_RECV','04':'FIN_WAIT1','05':'FIN_WAIT2',"
    "'06':'TIME_WAIT','07':'CLOSE','08':'CLOSE_WAIT','09':'LAST_ACK','0A':'LISTEN','0B':'CLOSING'}\n"
    "inodes={}\n"
    "for pid in os.listdir('/proc'):\n"
    " if not pid.isdigit():continue\n"
    " try:\n"
    "  comm=open(f'/proc/{pid}/comm').read().strip()\n"
    "  for fd in os.listdir(f'/proc/{pid}/fd'):\n"
    "   try:\n"
    "    l=os.readlink(f'/proc/{pid}/fd/{fd}')\n"
    "    if l.startswith('socket:['):inodes[l[8:-1]]=f'{comm}({pid})'\n"
    "   except:pass\n"
    " except:pass\n"
    "rows=[];seen=set()\n"
    "for path,v6 in[('/proc/net/tcp',False),('/proc/net/tcp6',True)]:\n"
    " try:\n"
    "  for line in open(path):\n"
    "   p=line.split()\n"
    "   if len(p)<10 or not p[0][0].isdigit():continue\n"
    "   lh,lp=p[1].split(':');rh,rp=p[2].split(':')\n"
    "   st=ST.get(p[3].upper(),p[3]);inode=p[9]\n"
    "   la=h6(lh)if v6 else h4(lh);ra=h6(rh)if v6 else h4(rh)\n"
    "   k=(st,f'{la}:{int(lp,16)}',f'{ra}:{int(rp,16)}')\n"
    "   if k not in seen:seen.add(k);rows.append({'s':st,'l':k[1],'r':k[2],'p':inodes.get(inode,'')})\n"
    " except:pass\n"
    "print(json.dumps(rows))\n"
)

_INODE_SH = (
    "for p in /proc/[0-9]*; do "
    "  c=$(cat \"$p/comm\" 2>/dev/null)||continue; pid=\"${p##*/}\"; "
    "  for f in \"$p/fd/\"*; do [ -L \"$f\" ]||continue; "
    "    l=$(readlink \"$f\" 2>/dev/null)||continue; "
    "    case \"$l\" in socket:\\[*) i=\"${l#socket:[}\"; printf '%s\\t%s(%s)\\n' \"${i%]}\" \"$c\" \"$pid\";; esac; "
    "  done; "
    "done 2>/dev/null"
)

_PROBE_PS_PY = (
    "import os,json\n"
    "def uid2name(uid):\n"
    " try:\n"
    "  for l in open('/etc/passwd'):\n"
    "   p=l.split(':');\n"
    "   if p[2]==uid:return p[0]\n"
    " except:pass\n"
    " return uid\n"
    "procs=[]\n"
    "for pid in os.listdir('/proc'):\n"
    " if not pid.isdigit():continue\n"
    " try:\n"
    "  comm=open(f'/proc/{pid}/comm').read().strip()\n"
    "  status={k.strip():v.strip() for line in open(f'/proc/{pid}/status') for k,v in [line.split(':',1)]}\n"
    "  raw_cmd=open(f'/proc/{pid}/cmdline').read().replace('\\x00',' ').strip()\n"
    "  cmd=(raw_cmd or comm)[:120]\n"
    "  ppid=int(status.get('PPid','0'))\n"
    "  uid=status.get('Uid','0 0 0 0').split()[1]\n"
    "  rss=int(status.get('VmRSS','0 kB').split()[0])\n"
    "  procs.append({'pid':int(pid),'ppid':ppid,'user':uid2name(uid),'rss':rss,'cmd':cmd})\n"
    " except:pass\n"
    "procs.sort(key=lambda p:p['pid'])\n"
    "print(json.dumps(procs))\n"
)

_PROBE_PS_SH = "ps -eo pid,ppid,user,rss,args --no-headers 2>/dev/null | head -200"

def _parse_proc_tcp(raw, inodes):
    rows = []
    seen: set = set()
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 10 or not parts[0][0].isdigit():
            continue
        lh, lp = parts[1].split(":")
        rh, rp = parts[2].split(":")
        state = _TCP_STATES_HEX.get(parts[3].upper(), parts[3])
        inode = parts[9]
        try:
            if len(lh) == 8:
                la = _socket.inet_ntop(_socket.AF_INET, bytes.fromhex(lh)[::-1])
                ra = _socket.inet_ntop(_socket.AF_INET, bytes.fromhex(rh)[::-1])
            else:
                lb = bytes.fromhex(lh)
                lb = lb[0:4][::-1] + lb[4:8][::-1] + lb[8:12][::-1] + lb[12:16][::-1]
                la = _socket.inet_ntop(_socket.AF_INET6, lb)
                if la.startswith("::ffff:"): la = la[7:]
                rb = bytes.fromhex(rh)
                rb = rb[0:4][::-1] + rb[4:8][::-1] + rb[8:12][::-1] + rb[12:16][::-1]
                ra = _socket.inet_ntop(_socket.AF_INET6, rb)
                if ra.startswith("::ffff:"): ra = ra[7:]
            k = (state, f"{la}:{int(lp, 16)}", f"{ra}:{int(rp, 16)}")
            if k not in seen:
                seen.add(k)
                rows.append({"state": state, "local": k[1], "remote": k[2], "proc": inodes.get(inode, "")})
        except Exception:
            pass
    return rows


def local_run(argv):
    r = subprocess.run(argv, capture_output=True, timeout=10, check=False)
    return r.returncode, r.stdout


def collect_connections(run):
    try:
        code, out = run(["python3", "-c", _PROBE_PY])
        if code == 0 and out:
            return [{"state": c["s"], "local": c["l"], "remote": c["r"], "proc": c["p"]}
                    for c in json.loads(out.decode("utf-8", errors="replace").strip())]
    except Exception:
        pass
    try:
        _, raw_out = run(["sh", "-c", "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null"])
        _, inode_out = run(["sh", "-c", _INODE_SH])
        inodes = {}
        for line in (inode_out or b"").decode("utf-8", errors="replace").splitlines():
            parts = line.split("\t", 1)
            if len(parts) == 2:
                inodes[parts[0].strip()] = parts[1].strip()
        return _parse_proc_tcp((raw_out or b"").decode("utf-8", errors="replace"), inodes)
    except Exception:
        return []


def collect_processes(run):
    try:
        code, out = run(["python3", "-c", _PROBE_PS_PY])
        if code == 0 and out:
            return json.loads(out.decode("utf-8", errors="replace").strip())
    except Exception:
        pass
    try:
        code, out = run(["sh", "-c", _PROBE_PS_SH])
        if code == 0 and out:
            procs = []
            for line in out.decode("utf-8", errors="replace").splitlines():
                parts = line.split(None, 4)
                if len(parts) >= 4:
                    procs.append({
                        "pid": int(parts[0]) if parts[0].isdigit() else 0,
                        "ppid": int(parts[1]) if parts[1].isdigit() else 0,
                        "user": parts[2],
                        "rss": int(parts[3]) if parts[3].isdigit() else 0,
                        "cmd": parts[4] if len(parts) > 4 else "",
                    })
            return procs
    except Exception:
        pass
    return []
