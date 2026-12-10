import base64
import os

import psycopg2.extras

from penforge import config
from penforge.db.connection import _cursor, _read_report_content
from penforge.db import steps as _db_steps


PRIORITY_CHOICES = {1: "Urgente", 3: "Haute", 5: "Normale", 7: "Basse", 9: "Arrière-plan"}
_VALID_PRIORITIES = frozenset(PRIORITY_CHOICES)


def start_scan(domain, target_url=None, excluded=None, priority=5):
    """Insère un nouveau scan. target_url : URL de la cible si elle a un chemin (None pour un domaine).
    excluded : liste de (step_id, label) enregistrés SKIP d'emblée."""
    if priority not in _VALID_PRIORITIES:
        priority = 5
    with _cursor() as cur:
        cur.execute(
            "INSERT INTO scans (domain, target_url, priority) VALUES (%s, %s, %s) RETURNING id",
            (domain, target_url, priority),
        )
        scan_id = cur.fetchone()[0]
    for step_id, label in excluded or []:
        _db_steps.mark_step_skipped(scan_id, step_id, label, "exclu avant le lancement du scan")
    return scan_id


def finish_scan(scan_id, ok, fail, skip):
    with _cursor() as cur:
        cur.execute(
            """
            UPDATE scans
            SET finished_at = now(), ok_count = %s, fail_count = %s, skip_count = %s, current_step = NULL
            WHERE id = %s
            """,
            (ok, fail, skip, scan_id),
        )


def append_logs(scan_id, lines, step_id=None):
    with _cursor() as cur:
        psycopg2.extras.execute_values(
            cur, "INSERT INTO scan_logs (scan_id, line, step_id) VALUES %s",
            [(scan_id, line, step_id) for line in lines],
        )


def create_job(domain, scan_id):
    with _cursor() as cur:
        cur.execute(
            "INSERT INTO jobs (domain, status, scan_id) VALUES (%s, 'queued', %s) RETURNING id",
            (domain, scan_id),
        )
        return cur.fetchone()[0]


def mark_job_pending(job_id):
    """Marque un job comme en attente d'un slot domaine libre (config.MAX_CONCURRENT_DOMAINS)."""
    with _cursor() as cur:
        cur.execute("UPDATE jobs SET status = 'pending' WHERE id = %s", (job_id,))


def get_oldest_pending_job():
    """(job_id, scan_id) du plus ancien job 'pending', ou None s'il n'y en a aucun."""
    with _cursor() as cur:
        cur.execute("SELECT id, scan_id FROM jobs WHERE status = 'pending' ORDER BY id LIMIT 1")
        row = cur.fetchone()
    return (row[0], row[1]) if row else None


def stop_scan(scan_id):
    """Demande l'arrêt si une étape est active. Retourne False sinon."""
    with _cursor() as cur:
        cur.execute("SELECT 1 FROM scan_steps WHERE scan_id = %s AND status = 'RUNNING'", (scan_id,))
        if cur.fetchone() is None:
            return False
        cur.execute("UPDATE jobs SET status = 'stopped' WHERE scan_id = %s", (scan_id,))
    return True


def resume_scan(scan_id):
    """None si non reprennable. Sinon (domain, {step_ids déjà OK/FAIL/SKIP})."""
    with _cursor() as cur:
        cur.execute(
            """
            SELECT domain FROM scans s WHERE s.id = %s AND s.finished_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM scan_steps WHERE scan_id = s.id AND status = 'RUNNING')
            """,
            (scan_id,),
        )
        row = cur.fetchone()
        if row is None:
            return None
        domain = row[0]
        cur.execute(
            "SELECT step_id FROM scan_steps WHERE scan_id = %s AND status IN ('OK', 'FAIL', 'SKIP')",
            (scan_id,),
        )
        done = {r[0] for r in cur.fetchall()}
        cur.execute("UPDATE jobs SET status = 'running' WHERE scan_id = %s", (scan_id,))
    return domain, done


def begin_rerun(scan_id):
    """Retourne le domaine du scan si actif, None sinon."""
    with _cursor() as cur:
        cur.execute("SELECT domain FROM scans WHERE id = %s AND finished_at IS NULL", (scan_id,))
        row = cur.fetchone()
    return row[0] if row else None


def tally_latest_statuses(scan_id):
    with _cursor() as cur:
        cur.execute(
            """
            SELECT status, count(*) FROM (
                SELECT DISTINCT ON (step_id) step_id, status FROM scan_steps
                WHERE scan_id = %s ORDER BY step_id, id DESC
            ) latest GROUP BY status
            """,
            (scan_id,),
        )
        counts = dict(cur.fetchall())
    return counts.get("OK", 0), counts.get("FAIL", 0), counts.get("SKIP", 0)


def finish_job_for_scan(scan_id, status):
    with _cursor() as cur:
        cur.execute(
            "UPDATE jobs SET status = %s, finished_at = now() WHERE scan_id = %s", (status, scan_id)
        )


def fail_job_for_scan(scan_id):
    with _cursor() as cur:
        cur.execute(
            "UPDATE jobs SET status = 'failed', finished_at = now() WHERE scan_id = %s AND status = 'running'",
            (scan_id,),
        )


def refresh_finished_counts(scan_id):
    ok, fail, skip = tally_latest_statuses(scan_id)
    with _cursor() as cur:
        cur.execute(
            "UPDATE scans SET ok_count = %s, fail_count = %s, skip_count = %s "
            "WHERE id = %s AND finished_at IS NOT NULL",
            (ok, fail, skip, scan_id),
        )


def get_findings(scan_id, step_id=None, severity=None, min_confidence=None):
    with _cursor() as cur:
        conditions = ["scan_id = %s"]
        params = [scan_id]
        if step_id is not None:
            conditions.append("step_id = %s")
            params.append(step_id)
        if severity is not None:
            conditions.append("severity = %s")
            params.append(severity)
        if min_confidence is not None:
            conditions.append("confidence >= %s")
            params.append(min_confidence)
        cur.execute(
            "SELECT id, step_id, severity, title, detail, recommendation, commands, confidence, screenshot, "
            "verification, evidence "
            f"FROM findings WHERE {' AND '.join(conditions)} ORDER BY id",
            params,
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]


def get_target_profile(scan_id):
    with _cursor() as cur:
        cur.execute("SELECT target_profile FROM scans WHERE id = %s", (scan_id,))
        row = cur.fetchone()
    return row[0] if row else {}


def merge_target_profile(scan_id, profile):
    """Fusion superficielle côté SQL (atomique) : évite une race entre étapes qui tournent en
    parallèle dans la même vague et écrivent sur des clés différentes (ex. whatweb vs nmap)."""
    with _cursor() as cur:
        cur.execute(
            "UPDATE scans SET target_profile = target_profile || %s::jsonb WHERE id = %s",
            (psycopg2.extras.Json(profile), scan_id),
        )


def scan_exists(scan_id):
    """Faux pour une tâche orpheline (scan supprimé alors que la tâche attendait dans la file Celery)."""
    with _cursor() as cur:
        cur.execute("SELECT 1 FROM scans WHERE id = %s", (scan_id,))
        return cur.fetchone() is not None


def get_scan_target_url(scan_id):
    with _cursor() as cur:
        cur.execute("SELECT target_url FROM scans WHERE id = %s", (scan_id,))
        row = cur.fetchone()
    return row[0] if row else None


def get_scan_priority(scan_id):
    with _cursor() as cur:
        cur.execute("SELECT priority FROM scans WHERE id = %s", (scan_id,))
        row = cur.fetchone()
    return row[0] if row else 5


def set_scan_priority(scan_id, priority):
    if priority not in _VALID_PRIORITIES:
        return False
    with _cursor() as cur:
        cur.execute("UPDATE scans SET priority = %s WHERE id = %s RETURNING id", (priority, scan_id))
        return cur.fetchone() is not None


_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _screenshot_data_uri(scan_id, rel_path):
    """Image de preuve encodée en data URI : le rapport reste un fichier unique, lisible hors serveur."""
    if not rel_path:
        return None
    path = os.path.join(config.SCANS_ROOT, str(scan_id), rel_path)
    if not os.path.isfile(path):
        return None
    with open(path, "rb") as fh:
        return "data:image/png;base64," + base64.b64encode(fh.read()).decode("ascii")


def get_scan_report_data(scan_id):
    """Scan + étapes + findings groupés par sévérité, pour les rapports (export web et CLI
    `penforge report`, qui rendent le même template Jinja à partir de ces mêmes données).
    Retourne None si le scan n'existe pas."""
    with _cursor() as cur:
        cur.execute("SELECT * FROM scans WHERE id = %s", (scan_id,))
        row = cur.fetchone()
        if row is None:
            return None
        scan = dict(zip([d[0] for d in cur.description], row))
        cur.execute(
            "SELECT step_id, label, status, note FROM ("
            "  SELECT DISTINCT ON (step_id) * FROM scan_steps WHERE scan_id = %s ORDER BY step_id, id DESC"
            ") latest ORDER BY recorded_at",
            (scan_id,),
        )
        steps = [dict(zip([d[0] for d in cur.description], r)) for r in cur.fetchall()]
    findings_by_severity = {}
    for f in get_findings(scan_id):
        f["screenshot_data"] = _screenshot_data_uri(scan_id, f["screenshot"])
        findings_by_severity.setdefault(f["severity"], []).append(f)
    findings_by_severity = {k: findings_by_severity[k] for k in _SEVERITY_ORDER if k in findings_by_severity}
    return {"scan": scan, "steps": steps, "findings_by_severity": findings_by_severity}


def insert_findings(scan_id, findings):
    """Insère les findings et retourne leurs id, dans le même ordre, pour que l'appelant puisse
    ensuite enrichir leurs commandes (cf. pentest.chaining)."""
    if not findings:
        return []
    with _cursor() as cur:
        rows = psycopg2.extras.execute_values(
            cur,
            "INSERT INTO findings (scan_id, step_id, severity, title, detail, recommendation, commands, confidence, "
            "verification, evidence, screenshot) VALUES %s RETURNING id",
            [
                (scan_id, f["step_id"], f["severity"], f["title"], f.get("detail"), f.get("recommendation"),
                 psycopg2.extras.Json(f.get("commands") or []), f.get("confidence", 100),
                 f.get("verification"), f.get("evidence"), f.get("screenshot"))
                for f in findings
            ],
            fetch=True,
        )
        return [r[0] for r in rows]


def get_candidates(scan_id, limit):
    """Findings IA en attente de vérification active (cf. pentest/steps/ai_investigate.py)."""
    with _cursor() as cur:
        cur.execute(
            "SELECT id, severity, title, detail, evidence FROM findings "
            "WHERE scan_id = %s AND verification = 'candidate' ORDER BY id LIMIT %s",
            (scan_id, limit),
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]


def set_verification(finding_id, verification, evidence):
    with _cursor() as cur:
        cur.execute(
            "UPDATE findings SET verification = %s, evidence = %s WHERE id = %s",
            (verification, evidence, finding_id),
        )


def downgrade_finding(finding_id, severity, confidence, extra_detail):
    """Corrige un finding déjà inséré quand une source plus fiable le contredit après coup
    (ex. a2sv ↔ sslscan/sslyze sur CRIME/Anonymous Cipher, cf. pentest.runner._correlate_ssl_findings).
    Le detail d'origine est conservé, la correction est ajoutée à la suite."""
    with _cursor() as cur:
        cur.execute(
            "UPDATE findings SET severity = %s, confidence = %s, "
            "detail = coalesce(detail, '') || %s WHERE id = %s",
            (severity, confidence, extra_detail, finding_id),
        )


def annotate_finding(finding_id, extra_detail):
    """Ajoute une note au detail d'un finding déjà inséré, sans toucher à severity/confidence/
    verification (cf. downgrade_finding pour une correction qui change ces valeurs). Utilisé quand
    ai_active_verify ne peut pas trancher un candidat parce que la requête de vérification elle-même
    a été bloquée par un WAF/anti-bot, pour distinguer ce cas d'un "inconclusive" par manque de preuve."""
    with _cursor() as cur:
        cur.execute(
            "UPDATE findings SET detail = coalesce(detail, '') || %s WHERE id = %s",
            (extra_detail, finding_id),
        )


def append_finding_commands(finding_id, commands):
    """Ajoute des commandes supplémentaires à un finding déjà inséré (cf. pentest.chaining)."""
    if not commands:
        return
    with _cursor() as cur:
        cur.execute(
            "UPDATE findings SET commands = coalesce(commands, '[]'::jsonb) || %s::jsonb WHERE id = %s",
            (psycopg2.extras.Json(commands), finding_id),
        )
