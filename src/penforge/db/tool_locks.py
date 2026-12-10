from penforge.db.connection import _cursor


def reset_tool_locks():
    """Vide tool_locks au démarrage du worker : récupère les verrous fuités par un crash
    (process hard-killé avant le finally). Même rôle que register_tor_ports/register_domain_slots."""
    with _cursor() as cur:
        cur.execute("TRUNCATE tool_locks")


def acquire_tool_lock(step_id, task_id):
    """Réserve l'outil step_id pour cette tâche. True si acquis, False s'il est déjà pris par un
    autre scan. Auto-amorçant : crée la ligne si absente. Atomique sous concurrence (verrou de ligne
    sur ON CONFLICT DO UPDATE ... WHERE)."""
    with _cursor() as cur:
        cur.execute(
            "INSERT INTO tool_locks (step_id, locked_by_task_id) VALUES (%s, %s) "
            "ON CONFLICT (step_id) DO UPDATE SET locked_by_task_id = EXCLUDED.locked_by_task_id "
            "WHERE tool_locks.locked_by_task_id IS NULL "
            "RETURNING step_id",
            (step_id, task_id),
        )
        return cur.fetchone() is not None


def release_tool_lock(task_id):
    """Libère tout verrou d'outil détenu par cette tâche (par task_id, idempotent)."""
    with _cursor() as cur:
        cur.execute("UPDATE tool_locks SET locked_by_task_id = NULL WHERE locked_by_task_id = %s", (task_id,))
