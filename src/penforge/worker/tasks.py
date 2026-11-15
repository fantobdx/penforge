import os

from celery import chord, group
from celery.signals import worker_ready

from penforge import config
from penforge.worker.app import app
from penforge.pentest.proxy import is_local_target, set_proxy_conf
from penforge.pentest.tor import write_proxychains_conf, start_tor_pool
from penforge.pentest.runner import execute_step, log_error, log_ok, log_warn
from penforge.pentest.steps import STEP_LABEL, CAIDO_STEPS
from penforge.pentest import caido as _caido
from penforge.db import scans as _db_scans
from penforge.db import steps as _db_steps
from penforge.db import tor as _db_tor
from penforge.db import domain_slots as _db_domain_slots
from penforge.ioc.extract import write_report as _ioc_write_report
import penforge.pentest.proxy as _proxy

_redis_client = None
_TOR_READY_KEY = "penforge:tor_ready"


def _get_redis():
    global _redis_client
    if _redis_client is None:
        import redis
        _redis_client = redis.from_url(config.CELERY_BROKER_URL, decode_responses=True)
    return _redis_client

try:
    from penforge.osint import OSINT_ROOT as _OSINT_ROOT
    from penforge.osint.username import run_username as _run_username
    from penforge.osint.phone import run_phone as _run_phone
    from penforge.osint.email_lookup import run_email as _run_email
    from penforge.osint.image import run_image as _run_image
    from penforge.osint.domain import run_domain as _run_domain
    _osint_available = True
except ImportError:
    _osint_available = False


@worker_ready.connect
def _on_worker_ready(**_kwargs):
    try:
        _get_redis().delete(_TOR_READY_KEY)
    except Exception:
        pass
    try:
        _db_steps.recover_crashed_steps()
    except Exception as exc:
        log_error(f"recover_crashed_steps a échoué (schéma DB manquant ?) : {exc}")
    try:
        _db_domain_slots.register_domain_slots(config.MAX_CONCURRENT_DOMAINS)
    except Exception as exc:
        log_error(f"register_domain_slots a échoué (schéma DB manquant ?) : {exc}")
    available = start_tor_pool()
    if not available:
        log_error("Instances Tor non disponibles. Scans pentest désactivés. OSINT opérationnel.")
    try:
        _get_redis().set(_TOR_READY_KEY, "1" if available else "0", ex=86400)
    except Exception:
        pass
    if available and config.CAIDO_ENABLED:
        # L'instance Tor dédiée (index 0 du pool) écoute en 0.0.0.0 — Caido (sur l'hôte) la
        # joint directement via l'IP du conteneur sur le bridge Docker (docker-proxy casse la
        # négociation SOCKS5 de Tor sur un port publié 127.0.0.1:port:port, constaté en test).
        import socket as _socket
        container_ip = _socket.gethostbyname(_socket.gethostname())
        if _caido.ensure_tor_upstream(container_ip, config.TOR_BASE_PORT):
            log_ok(f"Caido : upstream Tor configuré ({container_ip}:{config.TOR_BASE_PORT}).")
        else:
            log_warn("Caido : configuration de l'upstream Tor échouée, trafic Caido en direct (sans Tor).")


@app.task(bind=True, soft_time_limit=config.STEP_TIMEOUT,
          time_limit=config.STEP_TIMEOUT + config.STEP_KILL_GRACE)
def run_step_task(self, scan_id, domain, step_id):
    # Redelivery Celery (worker tué en cours d'étape) : l'étape a déjà une ligne, ne pas relancer l'outil.
    if _db_steps.step_task_recorded(self.request.id):
        return "DUPLICATE"
    local = is_local_target(domain)
    _proxy.USE_TOR = not local

    caido_active = config.CAIDO_ENABLED and step_id in CAIDO_STEPS and _caido.is_reachable()
    _proxy.set_caido_conf(config.CAIDO_PROXY_URL if caido_active else None)

    if not local:
        try:
            tor_status = _get_redis().get(_TOR_READY_KEY)
        except Exception:
            tor_status = "1"
        if tor_status is None:
            # Bootstrap Tor en cours dans le MainProcess — réessayer dans 15s
            raise self.retry(countdown=15, max_retries=config.STEP_TIMEOUT // 30)
        if tor_status == "0":
            row_id = _db_steps.mark_step_running(scan_id, step_id, STEP_LABEL[step_id], self.request.id)
            if row_id is not None:
                _db_steps.finish_step(row_id, "FAIL", "", note="Tor non disponible au démarrage du worker.")
            return "TOR_UNAVAILABLE"

    port = None
    try:
        if caido_active:
            # Circuit Tor dédié et fixe (upstream SOCKS de Caido, cf. caido.ensure_tor_upstream) —
            # pas de port tiré du pool : la rotation sur 429 cible ce circuit via rotate_circuit().
            _proxy.set_current_tor_port(config.TOR_BASE_PORT)
        elif not local:
            port = _db_tor.acquire_tor_port(self.request.id)
            if port is None:
                raise self.retry(countdown=30, max_retries=config.STEP_TIMEOUT // 30)
            _proxy.set_current_tor_port(port)

        scan_dir = os.path.join(config.SCANS_ROOT, str(scan_id))
        os.makedirs(scan_dir, exist_ok=True)
        conf_path = None
        if not local:
            conf_path = os.path.join(scan_dir, f".tor-{self.request.id}.conf")
            write_proxychains_conf(conf_path)
            set_proxy_conf(conf_path)

        step_row_id = _db_steps.mark_step_running(scan_id, step_id, STEP_LABEL[step_id], self.request.id)
        try:
            if step_row_id is None:
                return "STOPPED"
            old_cwd = os.getcwd()
            try:
                os.chdir(scan_dir)
                return execute_step(scan_id, domain, step_id, step_row_id)
            finally:
                os.chdir(old_cwd)
        finally:
            if conf_path and os.path.exists(conf_path):
                os.remove(conf_path)
    finally:
        _proxy.set_current_tor_port(None)
        if port is not None:
            _db_tor.release_tor_port(port)


def _release_domain_slot_and_dispatch_pending(scan_id):
    _db_domain_slots.release_domain_slot_for_scan(scan_id)
    from penforge.worker.scheduler import try_dispatch_pending
    try_dispatch_pending()


@app.task
def finalize_scan(scan_id):
    try:
        _ioc_write_report(os.path.join(config.SCANS_ROOT, str(scan_id)))
        ok, fail, skip = _db_scans.tally_latest_statuses(scan_id)
        _db_scans.finish_scan(scan_id, ok, fail, skip)
        _db_scans.finish_job_for_scan(scan_id, "done")
    except Exception as exc:  # noqa: BLE001
        log_error(f"clôture du scan {scan_id} échouée : {exc}")
        _db_scans.fail_job_for_scan(scan_id)
        _db_steps.fail_dangling_running_step(scan_id, str(exc))
    finally:
        _release_domain_slot_and_dispatch_pending(scan_id)


@app.task
def run_wave(scan_id, domain, waves, cp):
    """Lance la première vague d'étapes en parallèle ; son callback lance la vague suivante. Les vagues
    sont planifiées par scheduler._plan_waves : un chord à un seul niveau par vague, pas d'imbrication."""
    if not waves:
        finalize_scan.apply_async(args=(scan_id,))
        return
    head, rest = waves[0], waves[1:]
    body = run_wave.si(scan_id, domain, rest, cp) if rest else finalize_scan.si(scan_id)
    chord(
        group(*(run_step_task.si(scan_id, domain, s).set(priority=cp) for s in head)),
        body,
    ).apply_async()


@app.task
def recompute_counts(scan_id):
    _db_scans.refresh_finished_counts(scan_id)


@app.task(bind=True, name="osint_scan", soft_time_limit=config.OSINT_TIMEOUT,
          time_limit=config.OSINT_TIMEOUT + config.STEP_KILL_GRACE)
def run_osint(self, target_type, target, uuid):  # noqa: ARG001
    if not _osint_available:
        raise RuntimeError("Module osint non disponible dans ce worker.")
    outdir = os.path.join(_OSINT_ROOT, uuid)
    os.makedirs(outdir, exist_ok=True)
    fn = {
        "username": _run_username,
        "phone": _run_phone,
        "email": _run_email,
        "image": _run_image,
        "domain": _run_domain,
    }[target_type]
    output = fn(target, outdir)
    return {"output": output}
