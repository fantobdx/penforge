from celery import chain

from penforge import config
from penforge.pentest.steps import STEPS, STEP_LABEL
from penforge.db import scans as _db_scans
from penforge.db import domain_slots as _db_domain_slots
from penforge.worker.tasks import run_step_task, recompute_counts, run_wave

# Phase 1 : reconnaissance passive/réseau, doit se terminer avant les outils web
PHASE1_STEPS = frozenset({"subfinder", "nmap", "whois", "theharvester"})

STEP_DEPENDENCIES = {
    "whatweb": ("sploitctl_lookup", "metasploit"),
    "katana": ("ffuf", "trufflehog_web", "sqlmap"),
    "wpscan": ("wp_bruteforce",),
    "wp_bruteforce": ("credential_spray",),
    "httpx": ("dirsearch", "nikto", "nuclei", "dirb"),
}


def _celery_priority(db_priority):
    """Convertit la priorité DB (1=urgent → 9=bg) en priorité Celery Redis (9=max → 1=min)."""
    return 10 - max(1, min(9, db_priority))


def _plan_waves(step_ids, capacity):
    """Découpe les étapes en vagues successives. Une vague ne contient que des étapes dont tous les
    parents sont terminés (STEP_DEPENDENCIES ; toute étape de phase 2 attend la phase 1) et au plus
    `capacity` étapes en parallèle. Calcul fait à la planification, les vagues sont ensuite exécutées
    par run_wave sans imbriquer de chords (une imbrication profonde fait exploser la mémoire de Celery)."""
    parents = {s: set() for s in step_ids}
    for parent, children in STEP_DEPENDENCIES.items():
        for child in children:
            if parent in parents and child in parents:
                parents[child].add(parent)
    for s in step_ids:
        if s not in PHASE1_STEPS:
            parents[s].update(p for p in step_ids if p in PHASE1_STEPS)

    remaining, done, waves = list(step_ids), set(), []
    while remaining:
        ready = [s for s in remaining if parents[s] <= done]
        if not ready:
            raise ValueError(f"dépendances circulaires parmi les étapes : {remaining}")
        wave = ready[:capacity]
        waves.append(wave)
        done.update(wave)
        remaining = [s for s in remaining if s not in done]
    return waves


def _schedule_for(scan_id, domain, step_ids, priority=5):
    cp = _celery_priority(priority)
    waves = _plan_waves(step_ids, config.MAX_CONCURRENT_TASKS_PER_DOMAIN)
    return run_wave.si(scan_id, domain, waves, cp)


def _steps_for(domain, with_msf=True):
    steps = list(STEPS)
    if with_msf:
        steps.append("metasploit")
    return steps


def start_scan(domain, with_msf=True, excluded_steps=None, priority=5):
    """Crée le scan et son job. Dispatche immédiatement si un slot domaine est libre
    (config.MAX_CONCURRENT_DOMAINS), sinon le job reste 'pending' jusqu'à libération d'un slot
    (cf. try_dispatch_pending, appelée depuis finalize_scan)."""
    all_steps = _steps_for(domain, with_msf)
    excluded = set(excluded_steps or []) & set(all_steps)
    scan_id = _db_scans.start_scan(domain, excluded=[(s, STEP_LABEL[s]) for s in excluded], priority=priority)
    job_id = _db_scans.create_job(domain, scan_id)
    if _db_domain_slots.acquire_domain_slot(job_id) is None:
        _db_scans.mark_job_pending(job_id)
        return scan_id
    remaining = [step_id for step_id in all_steps if step_id not in excluded]
    _schedule_for(scan_id, domain, remaining, priority=priority).apply_async()
    return scan_id


def resume_scan(scan_id):
    result = _db_scans.resume_scan(scan_id)
    if result is None:
        return False
    domain, done = result
    priority = _db_scans.get_scan_priority(scan_id)
    missing = [step_id for step_id in _steps_for(domain) if step_id not in done]
    _schedule_for(scan_id, domain, missing, priority=priority).apply_async()
    return True


def try_dispatch_pending():
    """Si un slot domaine vient de se libérer, dispatche le job 'pending' le plus ancien (FIFO).
    Réutilise resume_scan() : un job pending n'a jamais eu d'étape exécutée, donc "étapes
    manquantes" = toutes les étapes non exclues, ce que resume_scan() calcule déjà correctement."""
    row = _db_scans.get_oldest_pending_job()
    if row is None:
        return
    job_id, scan_id = row
    if _db_domain_slots.acquire_domain_slot(job_id) is None:
        return
    resume_scan(scan_id)


def rerun_step(scan_id, step_id):
    domain = _db_scans.begin_rerun(scan_id)
    if domain is None:
        return False
    priority = _db_scans.get_scan_priority(scan_id)
    cp = _celery_priority(priority)
    chain(
        run_step_task.si(scan_id, domain, step_id).set(priority=cp),
        recompute_counts.si(scan_id),
    ).apply_async()
    return True
