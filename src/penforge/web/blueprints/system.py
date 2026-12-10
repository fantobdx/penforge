import collections
import json
import logging
import os
import re
import threading
import time
import urllib.request

try:
    import docker as docker_sdk
except ImportError:
    docker_sdk = None

import psycopg2
import redis
from flask import Blueprint, render_template, request

from penforge.probes import collect_connections, collect_processes
from penforge.web.mcp_client import call_tool
from penforge.worker.app import app as _celery_app

bp = Blueprint("system", __name__)
log = logging.getLogger(__name__)

SAMPLE_INTERVAL_S = 2
SAMPLE_WINDOW = 1800
EVENTS_WINDOW = 500
SNAPSHOT_LIMIT = 200
QUEUE_NAME = "celery"
UNACKED_KEY = "unacked"
_PRIORITY_SEPARATOR = "\x06\x16"
_MAX_PRIORITY = _celery_app.conf.task_queue_max_priority or 0
_QUEUE_KEYS = (
    [QUEUE_NAME]
    if not _MAX_PRIORITY
    else [QUEUE_NAME] + [f"{QUEUE_NAME}{_PRIORITY_SEPARATOR}{p}" for p in range(_MAX_PRIORITY + 1)]
)

DOCKER_INTERVAL_S = 5
DOCKER_SAMPLE_WINDOW = 720

_redis_client = redis.Redis.from_url(_celery_app.conf.broker_url)
_samples: collections.deque = collections.deque(maxlen=SAMPLE_WINDOW)
_events: collections.deque = collections.deque(maxlen=EVENTS_WINDOW)
_current_tasks: dict = {"pending": [], "unacked": []}
_samples_lock = threading.Lock()

_docker_samples: collections.deque = collections.deque(maxlen=DOCKER_SAMPLE_WINDOW)
_docker_lock = threading.Lock()

_conn_containers: list = []
_conn_containers_lock = threading.Lock()

_proc_cache: list = []
_proc_lock = threading.Lock()

_prev_cumul: dict = {}
_prev_tor_rotations: int | None = None

IDLE_AFTER_S = 30
_last_seen = float("-inf")
_active = threading.Event()

_CONN_ORDER = {"ESTAB": 0, "SYN_SENT": 1, "CLOSE_WAIT": 2, "FIN_WAIT1": 3,
               "FIN_WAIT2": 4, "TIME_WAIT": 5, "LISTEN": 6}



def _touch():
    global _last_seen
    _last_seen = time.monotonic()
    _active.set()


def _wait_if_idle():
    """Met la boucle en veille tant qu'aucune page de supervision n'a été consultée depuis IDLE_AFTER_S.
    Retourne True si la boucle a dormi (ses données précédentes ne sont plus à jour)."""
    slept = False
    while time.monotonic() - _last_seen > IDLE_AFTER_S:
        _active.clear()
        if time.monotonic() - _last_seen <= IDLE_AFTER_S:
            break
        slept = True
        _active.wait()
    return slept


def _get_conn():
    return psycopg2.connect()


def _task_info(raw):
    headers = raw.get("headers", {})
    return {"id": headers.get("id"), "task": headers.get("task"), "args": headers.get("argsrepr", "")}


def _read_queue():
    pending = {}
    for key in _QUEUE_KEYS:
        for item in _redis_client.lrange(key, 0, -1):
            info = _task_info(json.loads(item))
            if info["id"]:
                pending[info["id"]] = info
    unacked = {}
    for value in _redis_client.hvals(UNACKED_KEY):
        info = _task_info(json.loads(value)[0])
        unacked[info["id"]] = info
    return pending, unacked


def _take_server_metrics():
    global _prev_tor_rotations
    memory = _redis_client.info("memory")["used_memory"]
    clients = _redis_client.info("clients")["connected_clients"]
    capacity, busy = 0, 0
    try:
        with _get_conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT count(*), count(locked_by_task_id) FROM tor_instances")
            capacity, busy = cur.fetchone()
    except psycopg2.errors.UndefinedTable:
        pass
    rotations_delta = 0
    try:
        val = _redis_client.get("penforge:tor_rotations")
        total = int(val) if val else 0
        rotations_delta = 0 if _prev_tor_rotations is None else max(0, total - _prev_tor_rotations)
        _prev_tor_rotations = total
    except Exception:
        pass
    return {
        "busy": busy,
        "capacity": capacity,
        "memory_mb": round(memory / 1024 / 1024, 2),
        "clients": clients,
        "tor_rotations": rotations_delta,
    }


def _diff_events(before_pending, before_unacked, pending, unacked, now):
    found = []

    def add(label, tid, info):
        found.append({"t": now, "event": label, "task": info["task"], "args": info["args"], "id": tid})

    for tid, info in pending.items():
        if tid not in before_pending and tid not in before_unacked:
            add("en file", tid, info)
    for tid, info in unacked.items():
        if tid not in before_unacked:
            add("prise par un worker", tid, info)
    for tid, info in before_unacked.items():
        if tid not in unacked:
            add("remise en file" if tid in pending else "acquittée", tid, info)
    for tid, info in before_pending.items():
        if tid not in pending and tid not in unacked:
            add("retirée de la file", tid, info)
    return found


def _calc_cpu_percent(stats):
    try:
        cpu_delta = (stats["cpu_stats"]["cpu_usage"]["total_usage"]
                     - stats["precpu_stats"]["cpu_usage"]["total_usage"])
        sys_delta = (stats["cpu_stats"]["system_cpu_usage"]
                     - stats["precpu_stats"].get("system_cpu_usage", 0))
        ncpu = (stats["cpu_stats"].get("online_cpus")
                or len(stats["cpu_stats"]["cpu_usage"].get("percpu_usage", [None])))
        if sys_delta > 0 and cpu_delta >= 0:
            return round((cpu_delta / sys_delta) * ncpu * 100, 1)
    except (KeyError, TypeError, ZeroDivisionError):
        pass
    return 0.0


def _calc_mem_mb(stats):
    try:
        usage = stats["memory_stats"]["usage"]
        st = stats["memory_stats"].get("stats", {})
        cache = st.get("cache", st.get("total_inactive_file", 0))
        return round(max(0, usage - cache) / 1024 / 1024, 1)
    except (KeyError, TypeError):
        return 0.0


_CLOUDFLARED_URL = "http://cloudflared:2000"
# Compteurs Prometheus (cf. /metrics) utiles pour surveiller le tunnel OOB sans tout afficher.
_CLOUDFLARED_COUNTERS = (
    "cloudflared_tcp_active_sessions",
    "cloudflared_icmp_total_requests",
    "cloudflared_icmp_total_replies",
    "cloudflared_proxy_connect_streams_errors",
    "cloudflared_config_local_config_pushes_errors",
)


def _cloudflared_status():
    """État du tunnel OOB (wapiti-endpoint via cloudflared) utilisé par les steps wapiti et ssrf.
    /ready donne les connexions actives, /metrics (texte Prometheus) quelques compteurs clés."""
    try:
        with urllib.request.urlopen(f"{_CLOUDFLARED_URL}/ready", timeout=3) as resp:
            ready = json.loads(resp.read())
    except Exception:
        return {"up": False}
    counters = {}
    try:
        with urllib.request.urlopen(f"{_CLOUDFLARED_URL}/metrics", timeout=3) as resp:
            text = resp.read().decode("utf-8", errors="replace")
        for name in _CLOUDFLARED_COUNTERS:
            m = re.search(rf"^{name}\s+([\d.]+)", text, re.MULTILINE)
            if m:
                counters[name] = float(m.group(1))
    except Exception:
        pass
    return {
        "up": True,
        "ready_connections": ready.get("readyConnections", 0),
        "connector_id": ready.get("connectorId", ""),
        "counters": counters,
    }


def _disk_usage():
    try:
        sv = os.statvfs("/reports")
        total = sv.f_blocks * sv.f_frsize
        free = sv.f_bavail * sv.f_frsize
        return {"used_gb": round((total - free) / 1024 ** 3, 2), "total_gb": round(total / 1024 ** 3, 2)}
    except OSError:
        return {"used_gb": 0, "total_gb": 0}


def _calc_blkio(stats, container_id=""):
    r = w = 0
    for e in (stats.get("blkio_stats") or {}).get("io_service_bytes_recursive") or []:
        op, v = e.get("op", ""), e.get("value", 0)
        if op == "Read":
            r += v
        elif op == "Write":
            w += v
    if r == 0 and w == 0 and container_id:
        try:
            path = f"/host/cgroup/system.slice/docker-{container_id}.scope/io.stat"
            with open(path) as f:
                for line in f:
                    parts = line.split()
                    if not parts:
                        continue
                    major = int(parts[0].split(":")[0])
                    if major in (252, 253):
                        continue
                    kv = dict(item.split("=") for item in parts[1:] if "=" in item)
                    r += int(kv.get("rbytes", 0))
                    w += int(kv.get("wbytes", 0))
        except OSError:
            pass
    return r, w


def _calc_net(stats):
    rx = tx = 0
    for iface in ((stats.get("networks") or {}).values()):
        rx += iface.get("rx_bytes", 0)
        tx += iface.get("tx_bytes", 0)
    return rx, tx


def _exec_in(container):
    def run(argv):
        r = container.exec_run(argv, demux=False, user="root")
        return r.exit_code, r.output
    return run


def _short_name(container):
    name = re.sub(r"^(penforge|lab)-", "", container.name)
    return re.sub(r"-\d+$", "", name)


def _is_worker(container):
    return container.labels.get("com.docker.compose.service") == "pentest"


def _worker_probe(tool):
    try:
        return call_tool(tool)
    except Exception:
        log.exception("Échec de la sonde MCP %s", tool)
        return []


def _container_connections(container):
    rows = _worker_probe("probe_connections") if _is_worker(container) else collect_connections(_exec_in(container))
    return [{"container": _short_name(container), **r} for r in rows]


def _container_processes(container):
    rows = _worker_probe("probe_processes") if _is_worker(container) else collect_processes(_exec_in(container))
    return [{"container": _short_name(container), **r} for r in rows]


def _sample_loop():
    global _prev_tor_rotations
    before_pending, before_unacked = {}, {}
    while True:
        if _wait_if_idle():
            before_pending, before_unacked = {}, {}
            _prev_tor_rotations = None
        try:
            pending, unacked = _read_queue()
            now = int(time.time() * 1000)
            sample = {"t": now, "pending": len(pending), "unacked": len(unacked), **_take_server_metrics()}
            new_events = _diff_events(before_pending, before_unacked, pending, unacked, now)
            with _samples_lock:
                _samples.append(sample)
                _events.extend(new_events)
                _current_tasks["pending"] = list(pending.values())[:SNAPSHOT_LIMIT]
                _current_tasks["unacked"] = list(unacked.values())[:SNAPSHOT_LIMIT]
            before_pending, before_unacked = pending, unacked
        except Exception:
            log.exception("Échec de l'échantillonnage Redis/Postgres")
        time.sleep(SAMPLE_INTERVAL_S)


def _docker_sample_loop():
    client = None
    while True:
        if _wait_if_idle():
            _prev_cumul.clear()
        try:
            if docker_sdk is None:
                time.sleep(DOCKER_INTERVAL_S)
                continue
            if client is None:
                client = docker_sdk.from_env()
            containers = {}
            t_now = time.time()
            for c in client.containers.list():
                try:
                    s = c.stats(stream=False)
                    name = c.name
                    prev = _prev_cumul.get(name, {})
                    blkio_r, blkio_w = _calc_blkio(s, c.id)
                    net_rx, net_tx = _calc_net(s)
                    dt = max(t_now - prev.get("t", t_now - DOCKER_INTERVAL_S), 1)
                    containers[name] = {
                        "cpu": _calc_cpu_percent(s),
                        "mem_mb": _calc_mem_mb(s),
                        "disk_r": round(max(0, blkio_r - prev.get("blkio_r", blkio_r)) / dt / 1024, 1),
                        "disk_w": round(max(0, blkio_w - prev.get("blkio_w", blkio_w)) / dt / 1024, 1),
                        "net_rx": round(max(0, net_rx - prev.get("net_rx", net_rx)) / dt / 1024, 1),
                        "net_tx": round(max(0, net_tx - prev.get("net_tx", net_tx)) / dt / 1024, 1),
                    }
                    _prev_cumul[name] = {"blkio_r": blkio_r, "blkio_w": blkio_w,
                                         "net_rx": net_rx, "net_tx": net_tx, "t": t_now}
                except Exception:
                    pass
            sample = {
                "t": int(t_now * 1000),
                "containers": containers,
                "disk_r": round(sum(v["disk_r"] for v in containers.values()), 1),
                "disk_w": round(sum(v["disk_w"] for v in containers.values()), 1),
                "net_rx": round(sum(v["net_rx"] for v in containers.values()), 1),
                "net_tx": round(sum(v["net_tx"] for v in containers.values()), 1),
                **_disk_usage(),
            }
            with _docker_lock:
                _docker_samples.append(sample)
        except Exception:
            log.exception("Échec de l'échantillonnage Docker")
            client = None
        time.sleep(DOCKER_INTERVAL_S)


def _conn_refresh_loop():
    while True:
        _wait_if_idle()
        try:
            if docker_sdk is None:
                time.sleep(5)
                continue
            client = docker_sdk.from_env()
            all_conns = []
            for c in client.containers.list():
                all_conns.extend(_container_connections(c))
            all_conns.sort(key=lambda c: (c["container"], _CONN_ORDER.get(c["state"], 9), c["remote"]))
            with _conn_containers_lock:
                _conn_containers[:] = all_conns[:500]
        except Exception:
            log.exception("Échec refresh connexions conteneurs")
        time.sleep(5)


def _proc_refresh_loop():
    while True:
        _wait_if_idle()
        try:
            if docker_sdk is None:
                time.sleep(10)
                continue
            client = docker_sdk.from_env()
            all_procs = []
            for c in client.containers.list():
                all_procs.extend(_container_processes(c))
            with _proc_lock:
                _proc_cache[:] = all_procs
        except Exception:
            log.exception("Échec refresh processus conteneurs")
        time.sleep(10)


def start_background_threads():
    threading.Thread(target=_sample_loop, daemon=True, name="queue-sampler").start()
    threading.Thread(target=_docker_sample_loop, daemon=True, name="docker-sampler").start()
    threading.Thread(target=_conn_refresh_loop, daemon=True, name="conn-sampler").start()
    threading.Thread(target=_proc_refresh_loop, daemon=True, name="proc-sampler").start()


@bp.route("/system")
def system():
    _touch()
    return render_template("system.html")


@bp.route("/system/connections")
def system_connections():
    _touch()
    with _conn_containers_lock:
        return {"connections": list(_conn_containers)}


@bp.route("/system/processes")
def system_processes():
    _touch()
    with _proc_lock:
        return {"processes": list(_proc_cache)}


@bp.route("/system/cloudflared")
def system_cloudflared():
    _touch()
    return _cloudflared_status()


@bp.route("/system/metrics")
def system_metrics():
    _touch()
    since = request.args.get("since", "0")
    since = int(since) if since.isdigit() else 0
    with _docker_lock:
        recent = [s for s in _docker_samples if s["t"] > since]
    return {"samples": recent}


@bp.route("/stats")
def stats():
    return render_template("stats.html")


@bp.route("/stats/counters")
def stats_counters():
    with _get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT d.sessions, d.xact_commit, t.n_tup_ins
            FROM pg_stat_database d, pg_stat_user_tables t
            WHERE d.datname = current_database() AND t.relname = 'scan_logs'
            """
        )
        sessions, xact_commit, log_rows = cur.fetchone()
    return {"sessions": sessions, "xact_commit": xact_commit, "log_rows": log_rows}


@bp.route("/queues")
def queues():
    _touch()
    return render_template("queues.html")


@bp.route("/queues/metrics")
def queues_metrics():
    _touch()
    since = request.args.get("since", "0")
    since = int(since) if since.isdigit() else 0
    with _samples_lock:
        recent_samples = [s for s in _samples if s["t"] > since]
        recent_events = [e for e in _events if e["t"] > since]
        tasks_now = {"pending": list(_current_tasks["pending"]), "unacked": list(_current_tasks["unacked"])}
    return {"samples": recent_samples, "events": recent_events, "tasks": tasks_now}
