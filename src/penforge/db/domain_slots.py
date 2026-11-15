import psycopg2.extras

from penforge.db.connection import _cursor


def register_domain_slots(n):
    """Repeuple domain_slots avec exactement n slots libres. Appelée au démarrage du worker,
    comme register_tor_ports pour le pool Tor (cf. db/tor.py)."""
    with _cursor() as cur:
        cur.execute("TRUNCATE domain_slots")
        psycopg2.extras.execute_values(
            cur, "INSERT INTO domain_slots (slot) VALUES %s", [(i,) for i in range(n)]
        )


def acquire_domain_slot(job_id):
    """Réserve un slot libre pour ce job, retourne son numéro, ou None si tous sont occupés."""
    with _cursor() as cur:
        cur.execute(
            "SELECT slot FROM domain_slots WHERE locked_by_job_id IS NULL "
            "ORDER BY slot LIMIT 1 FOR UPDATE SKIP LOCKED"
        )
        row = cur.fetchone()
        if row is None:
            return None
        cur.execute("UPDATE domain_slots SET locked_by_job_id = %s WHERE slot = %s", (job_id, row[0]))
        return row[0]


def release_domain_slot_for_scan(scan_id):
    """Libère le slot détenu par le job associé à ce scan (job_id n'est pas connu par l'appelant)."""
    with _cursor() as cur:
        cur.execute(
            "UPDATE domain_slots SET locked_by_job_id = NULL "
            "WHERE locked_by_job_id IN (SELECT id FROM jobs WHERE scan_id = %s)",
            (scan_id,),
        )
