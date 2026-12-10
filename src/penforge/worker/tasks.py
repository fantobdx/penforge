import os
import threading

from celery import chord, group
from celery.signals import task_failure, worker_ready

from penforge import config
from penforge.worker.app import app
from penforge.pentest.proxy import is_local_target, set_proxy_conf
from penforge.pentest.tor import write_proxychains_conf, start_tor_pool
from penforge.pentest.vigolium_remote import bootstrap as _bootstrap_vigolium
from penforge.pentest.runner import execute_step, log_error, log_info
from penforge.pentest import chaining as _chaining
from penforge.pentest.steps import STEP_LABEL
from penforge.db import scans as _db_scans
from penforge.db import steps as _db_steps
from penforge.db import tor as _db_tor
from penforge.db import domain_slots as _db_domain_slots
from penforge.db import tool_locks as _db_tool_locks
from penforge.ioc.extract import write_report as _ioc_write_report
import penforge.pentest.proxy as _proxy

_redis_client = None
_TOR_READY_KEY = "penforge:tor_ready"

# Étapes dont le budget de temps dépasse le STEP_TIMEOUT partagé par défaut (cf. config.py) :
# appliqué par-appel via Celery (apply_async(soft_time_limit=..., time_limit=...)), qui prend le
# pas sur les valeurs par défaut du décorateur @app.task de run_step_task.
STEP_TIMEOUT_OVERRIDES = {
    "webvulnscan": config.WEBVULNSCAN_STEP_TIMEOUT,
    "wapiti": config.WAPITI_STEP_TIMEOUT,
    "container_scan": config.CONTAINER_SCAN_STEP_TIMEOUT,
    "caido_workflows": config.CAIDO_WORKFLOWS_STEP_TIMEOUT,
}


def _step_timeout_kwargs(step_id):
    soft = STEP_TIMEOUT_OVERRIDES.get(step_id)
    if soft is None:
        return {}
    return {"soft_time_limit": soft, "time_limit": soft + config.STEP_KILL_GRACE + config.STEP_HARD_LIMIT_MARGIN}


# Attente d'un verrou d'outil occupé par un autre domaine (cf. run_step_task) : même logique de
# retry que l'acquisition d'un port Tor. Un attendeur patiente au plus ~(MAX_CONCURRENT_DOMAINS-1)
# exécutions de l'outil le plus long (le nombre de détenteurs simultanés d'un même outil est borné
# par MAX_CONCURRENT_DOMAINS), d'où une marge large sur max_retries.
_TOOL_LOCK_COUNTDOWN = 20
_LONGEST_STEP_LIMIT = (max(config.STEP_TIMEOUT, *STEP_TIMEOUT_OVERRIDES.values())
                       + config.STEP_KILL_GRACE + config.STEP_HARD_LIMIT_MARGIN)
_TOOL_LOCK_MAX_RETRIES = (config.MAX_CONCURRENT_DOMAINS * _LONGEST_STEP_LIMIT) // _TOOL_LOCK_COUNTDOWN + 10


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


def _bootstrap_vigolium_background():
    """`vigolium doctor --fix` peut prendre plusieurs minutes (cf. vigolium_remote.bootstrap) :
    lancé dans un thread à part pour ne pas retarder la prise en charge des tâches par le
    worker (worker_ready bloque la consommation de la queue tant que le handler ne rend pas
    la main)."""
    try:
        _bootstrap_vigolium()
    except Exception as exc:
        log_error(f"vigolium doctor --fix a échoué de façon inattendue : {exc}")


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
    try:
        _db_tool_locks.reset_tool_locks()
    except Exception as exc:
        log_error(f"reset_tool_locks a échoué (schéma DB manquant ?) : {exc}")
    threading.Thread(target=_bootstrap_vigolium_background, name="vigolium-doctor", daemon=True).start()
    available = start_tor_pool()
    if not available:
        log_error("Instances Tor non disponibles. Scans pentest désactivés. OSINT opérationnel.")
    try:
        _get_redis().set(_TOR_READY_KEY, "1" if available else "0", ex=86400)
    except Exception:
        pass


@app.task(bind=True, soft_time_limit=config.STEP_TIMEOUT,
          time_limit=config.STEP_TIMEOUT + config.STEP_KILL_GRACE + config.STEP_HARD_LIMIT_MARGIN)
def run_step_task(self, scan_id, domain, step_id):
    # Redelivery Celery (worker tué en cours d'étape) : l'étape a déjà une ligne, ne pas relancer l'outil.
    if _db_steps.step_task_recorded(self.request.id):
        _db_steps.fail_interrupted_step(self.request.id)
        return "DUPLICATE"
    # Tâche orpheline : scan supprimé pendant que la tâche attendait dans la file. Sans ce contrôle,
    # l'INSERT dans scan_steps viole la clé étrangère et fait échouer le chord de la vague.
    if not _db_scans.scan_exists(scan_id):
        log_info(f"tâche {step_id} orpheline : scan {scan_id} absent de la base, tâche ignorée")
        return "ORPHAN"
    local = is_local_target(domain)
    _proxy.USE_TOR = not local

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
        if not local:
            port = _db_tor.acquire_tor_port(self.request.id)
            if port is None:
                raise self.retry(countdown=30, max_retries=config.STEP_TIMEOUT // 30)
            _proxy.set_current_tor_port(port)

        # Sérialisation globale par outil : un step_id ne tourne que pour un scan à la fois sur
        # toute la machine (cibles locales comme distantes). Occupé par un autre domaine -> on
        # relâche tout (le finally libère le port Tor) et on réessaie, sans immobiliser le process
        # du pool ni retenir le port pendant l'attente.
        if not _db_tool_locks.acquire_tool_lock(step_id, self.request.id):
            raise self.retry(countdown=_TOOL_LOCK_COUNTDOWN, max_retries=_TOOL_LOCK_MAX_RETRIES)

        scan_dir = os.path.join(config.SCANS_ROOT, str(scan_id))
        os.makedirs(scan_dir, exist_ok=True)
        conf_path = None
        if not local:
            conf_path = os.path.join(scan_dir, f".tor-{self.request.id}.conf")
            write_proxychains_conf(conf_path, port)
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
        _db_tool_locks.release_tool_lock(self.request.id)
        _proxy.set_current_tor_port(None)
        if port is not None:
            _db_tor.release_tor_port(port)


@task_failure.connect(sender=run_step_task)
def _on_step_task_lost(task_id=None, **_kwargs):
    """Filet de sécurité continu : recover_crashed_steps() ne tourne qu'au démarrage du process
    maître Celery (signal worker_ready), pas quand un seul enfant du pool prefork est tué (ex.
    hard time_limit atteint pendant un outil lent à réagir à SIGTERM). Le maître, lui, ne meurt
    pas et reçoit ce signal pour toute tâche perdue (WorkerLostError) : on répare tout de suite la
    ligne RUNNING associée plutôt que d'attendre un redémarrage complet du worker."""
    try:
        _db_steps.fail_interrupted_step(task_id)
    except Exception as exc:  # noqa: BLE001
        log_error(f"fail_interrupted_step a échoué pour la tâche {task_id} : {exc}")
    # Le finally de run_step_task ne s'exécute pas quand l'enfant prefork est hard-killé : libérer
    # ici le verrou d'outil, sinon cet outil resterait bloqué pour tous les domaines jusqu'au
    # redémarrage du worker (contrairement à un port Tor, une fuite ici gèle la sérialisation).
    try:
        _db_tool_locks.release_tool_lock(task_id)
    except Exception as exc:  # noqa: BLE001
        log_error(f"release_tool_lock a échoué pour la tâche {task_id} : {exc}")


def _release_domain_slot_and_dispatch_pending(scan_id):
    _db_domain_slots.release_domain_slot_for_scan(scan_id)
    from penforge.worker.scheduler import try_dispatch_pending
    try_dispatch_pending()


@app.task(soft_time_limit=config.AI_REPORT_TIMEOUT,
          time_limit=config.AI_REPORT_TIMEOUT + config.STEP_KILL_GRACE + config.STEP_HARD_LIMIT_MARGIN)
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
    else:
        # Rapport de synthèse IA (claude -p, abonnement Claude Code) : best-effort, ne doit jamais
        # remettre en cause la clôture du scan déjà actée ci-dessus.
        try:
            from penforge.pentest.steps.ai_report import generate_ai_report
            generate_ai_report(scan_id)
        except Exception as exc:  # noqa: BLE001
            log_error(f"rapport IA du scan {scan_id} non généré : {exc}")
    finally:
        _release_domain_slot_and_dispatch_pending(scan_id)


@app.task
def run_wave(scan_id, domain, waves, cp):
    """Lance la première vague d'étapes en parallèle ; son callback lance la vague suivante. Les vagues
    sont planifiées par scheduler._plan_waves : un chord à un seul niveau par vague, pas d'imbrication.

    Avant de lancer la vague, consulte pentest.chaining.pending_skips() sur toutes les étapes encore
    à planifier : les step_id retenus (règles de contenu câblées en dur + décisions du step
    ai_triage) sont marqués SKIP avec leur raison et retirés des vagues, sans toucher à l'ordre
    structurel déjà calculé (STEP_DEPENDENCIES). Best-effort : une erreur ici laisse les vagues
    inchangées plutôt que de bloquer le scan."""
    if not waves:
        finalize_scan.apply_async(args=(scan_id,))
        return
    try:
        skips = _chaining.pending_skips(scan_id, [s for w in waves for s in w])
    except Exception as exc:  # noqa: BLE001
        log_error(f"pending_skips a échoué pour le scan {scan_id} : {exc}")
        skips = {}
    if skips:
        for step_id, reason in skips.items():
            _db_steps.mark_step_skipped(scan_id, step_id, STEP_LABEL[step_id], reason)
        waves = [w for w in ([s for s in w if s not in skips] for w in waves) if w]
    if not waves:
        finalize_scan.apply_async(args=(scan_id,))
        return
    head, rest = waves[0], waves[1:]
    body = run_wave.si(scan_id, domain, rest, cp) if rest else finalize_scan.si(scan_id)
    chord(
        group(*(run_step_task.si(scan_id, domain, s).set(priority=cp, **_step_timeout_kwargs(s)) for s in head)),
        body,
    ).apply_async()


@app.task
def recompute_counts(scan_id):
    _db_scans.refresh_finished_counts(scan_id)


@app.task(bind=True, name="osint_scan", soft_time_limit=config.OSINT_TIMEOUT,
          time_limit=config.OSINT_TIMEOUT + config.STEP_KILL_GRACE + config.STEP_HARD_LIMIT_MARGIN)
def run_osint(self, target_type, target, uuid, options=None):  # noqa: ARG001
    if not _osint_available:
        raise RuntimeError("Module osint non disponible dans ce worker.")
    outdir = os.path.join(_OSINT_ROOT, uuid)
    os.makedirs(outdir, exist_ok=True)
    if target_type == "username":
        output = _run_username(target, outdir, options)
    else:
        fn = {
            "phone": _run_phone,
            "email": _run_email,
            "image": _run_image,
            "domain": _run_domain,
        }[target_type]
        output = fn(target, outdir)
    return {"output": output}
