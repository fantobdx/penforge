from urllib.parse import urlsplit

from celery import chain

from penforge import config
from penforge.pentest.steps import STEPS, STEP_LABEL
from penforge.db import scans as _db_scans
from penforge.db import domain_slots as _db_domain_slots
from penforge.worker.tasks import run_step_task, recompute_counts, run_wave, _step_timeout_kwargs

# Phase 1 : reconnaissance passive/réseau, doit se terminer avant les outils web
PHASE1_STEPS = frozenset({"subfinder", "nmap", "whois", "theharvester"})

STEP_DEPENDENCIES = {
    # wpscan/joomscan/droopescan_* attendent whatweb : pentest.chaining.pending_skips() ne peut
    # sauter les scanners CMS concurrents (cf. worker.tasks.run_wave) qu'une fois le profil de
    # cible (pentest.targeting) rempli par le step qui vient de terminer.
    "whatweb": ("sploitctl_lookup", "metasploit", "wpscan", "joomscan",
                "droopescan_drupal", "droopescan_silverstripe", "droopescan_moodle", "ai_triage"),
    "katana": ("ffuf", "trufflehog_web", "sqlmap", "open_redirect", "idor", "ssrf",
               "domain_osint", "api_spec_scan", "webvulnscan", "caido_workflows", "playwright_browse"),
    # domain_osint fusionne les URLs Wayback à paramètre dans crawl-urls.txt (cf.
    # steps/domain_osint.py::_merge_wayback_into_crawl) : il doit tourner après katana (qui écrit
    # ce fichier via -o, l'écraserait sinon) et avant les étapes qui le lisent, pour qu'elles
    # voient aussi ces URLs au lieu de rester SKIP faute de paramètre dans le seul crawl actif.
    # api_spec_scan doit aussi attendre domain_osint (pas seulement katana) : les deux font un
    # append sur le même crawl-urls.txt (cf. steps/api_spec_scan.py::_merge_into_crawl) et seraient
    # sinon planifiés dans la même vague, avec un risque d'écriture concurrente sur ce fichier.
    "domain_osint": ("ffuf", "sqlmap", "open_redirect", "idor", "ssrf", "webvulnscan", "api_spec_scan",
                     "caido_workflows"),
    "api_spec_scan": ("ffuf", "sqlmap", "open_redirect", "idor", "ssrf", "webvulnscan", "caido_workflows"),
    # caido_workflows teste les URLs découvertes (crawl-urls.txt, httpx-live.txt, dirb, ffuf) et relit
    # l'historique que la navigation proxifiée a rempli (playwright_browse).
    "playwright_browse": ("caido_workflows",),
    "wpscan": ("wp_bruteforce",),
    "wp_bruteforce": ("credential_spray",),
    # service_scan/service_bruteforce lisent les findings nmap (ports/services ouverts) : ils
    # attendent donc nmap. nmap étant en phase 1, cette dépendance est déjà garantie par _plan_waves
    # (toute étape de phase 2 attend la phase 1), mais on la rend explicite pour la lisibilité.
    "nmap": ("service_scan", "service_bruteforce"),
    "httpx": ("dirsearch", "nikto", "nuclei", "dirb", "vigolium", "ai_triage", "caido_workflows"),
    # wpscan lit ces 3 rapports pour repérer des sous-domaines WordPress supplémentaires à scanner
    # (cf. steps/wpscan.py::_extra_wp_targets) : il doit donc attendre qu'ils soient écrits.
    "dirb": ("auth_bypass", "wpscan", "caido_workflows"),
    "nikto": ("wpscan",),
    "dirsearch": ("wpscan",),
    "ffuf": ("auth_bypass", "caido_workflows"),
    # ai_triage n'a de sens que s'il tourne AVANT les étapes qu'il peut sauter : sinon il devient
    # un simple pair de whatweb/httpx et _plan_waves (capacité limitée, ordre de STEPS) le relègue
    # en fin de scan quand il n'y a plus rien à trier (cf. scan 7 : une seule étape restante lors
    # de son exécution). Ces étapes attendent donc explicitement ai_triage, pas seulement
    # whatweb/httpx, pour que pentest.chaining.pending_skips() ait un vrai menu à filtrer avant
    # qu'elles ne partent.
    "ai_triage": ("sploitctl_lookup", "metasploit", "wpscan", "joomscan",
                  "droopescan_drupal", "droopescan_silverstripe", "droopescan_moodle",
                  "dirsearch", "nikto", "nuclei", "dirb", "vigolium"),
    "ai_deep_read": ("ai_active_verify",),
}

# Étapes qui décrivent le domaine ou l'hôte entier (OSINT, ports, bruteforce d'hôte). Pour une URL
# avec chemin, l'hôte est souvent mutualisé (ex. PaaS) : ces étapes toucheraient d'autres applications
# et d'autres clients de l'hébergeur, elles sont donc exclues d'office.
SHARED_HOST_SKIP_STEPS = frozenset({
    "whois", "theharvester", "subfinder", "domain_osint", "metagoofil",
    "nmap", "metasploit", "credential_spray", "wp_bruteforce", "smb_enum", "container_scan",
    "service_scan", "service_bruteforce",
})

# Étapes de creusement IA : relisent les rapports de toutes les autres étapes (cf. _plan_waves).
AI_DEEP_STEPS = frozenset({"ai_deep_read", "ai_active_verify"})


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
        if s in AI_DEEP_STEPS:
            parents[s].update(p for p in step_ids if p not in AI_DEEP_STEPS)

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


def split_target(target):
    """Retourne (domaine, URL de la cible ou None). Une URL sans chemin équivaut à son domaine."""
    if "://" not in target:
        return target, None
    parts = urlsplit(target)
    return parts.hostname, (target if parts.path else None)


def start_scan(target, with_msf=True, excluded_steps=None, priority=5):
    """Crée le scan et son job. target : domaine nu ou URL normalisée (cf. runner.parse_targets).
    Dispatche immédiatement si un slot domaine est libre (config.MAX_CONCURRENT_DOMAINS), sinon le job
    reste 'pending' jusqu'à libération d'un slot (cf. try_dispatch_pending, appelée depuis finalize_scan)."""
    domain, target_url = split_target(target)
    all_steps = _steps_for(domain, with_msf)
    excluded_ids = set(excluded_steps or [])
    if target_url:
        excluded_ids |= SHARED_HOST_SKIP_STEPS
    excluded = excluded_ids & set(all_steps)
    scan_id = _db_scans.start_scan(domain, target_url=target_url,
                                   excluded=[(s, STEP_LABEL[s]) for s in excluded], priority=priority)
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
        run_step_task.si(scan_id, domain, step_id).set(priority=cp, **_step_timeout_kwargs(step_id)),
        recompute_counts.si(scan_id),
    ).apply_async()
    return True
