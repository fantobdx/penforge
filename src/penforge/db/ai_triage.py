"""Décisions du step pentest.steps.ai_triage : jamais exécutées directement, seulement lues par
pentest.chaining.pending_skips() comme les règles de contenu câblées en dur."""

import psycopg2.extras

from penforge.db.connection import _cursor


def insert_decisions(scan_id, decisions):
    """decisions : liste de dicts {step_id, action, reason}."""
    if not decisions:
        return
    with _cursor() as cur:
        psycopg2.extras.execute_values(
            cur,
            "INSERT INTO ai_triage_decisions (scan_id, step_id, action, reason) VALUES %s",
            [(scan_id, d["step_id"], d["action"], d.get("reason")) for d in decisions],
        )


def get_skips(scan_id):
    """{step_id: raison} pour les décisions action='skip' les plus récentes de ce scan."""
    with _cursor() as cur:
        cur.execute(
            "SELECT DISTINCT ON (step_id) step_id, reason FROM ai_triage_decisions "
            "WHERE scan_id = %s AND action = 'skip' ORDER BY step_id, id DESC",
            (scan_id,),
        )
        return {r[0]: (r[1] or "décision ai_triage") for r in cur.fetchall()}


def get_decisions(scan_id):
    with _cursor() as cur:
        cur.execute(
            "SELECT step_id, action, reason, created_at FROM ai_triage_decisions "
            "WHERE scan_id = %s ORDER BY id",
            (scan_id,),
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
