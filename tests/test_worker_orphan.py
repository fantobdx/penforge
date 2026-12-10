"""Tests unitaires : tâche d'étape orpheline (scan supprimé pendant que la tâche attendait dans la file).

Sans contrôle, l'INSERT dans scan_steps viole la clé étrangère et fait échouer le chord de la vague.
run_step_task doit retourner "ORPHAN" avant toute acquisition de ressource (verrou d'outil, port Tor,
dossier de scan).

Lancer : python3 -m unittest tests/test_worker_orphan.py -v
(depuis un environnement avec celery, redis et psycopg2 installés).
"""

import unittest
from unittest import mock

from penforge.worker import tasks


class OrphanStepTaskTest(unittest.TestCase):
    def _run(self, scan_exists):
        fake_self = mock.Mock()
        fake_self.request.id = "task-1"
        with mock.patch.object(tasks._db_steps, "step_task_recorded", return_value=False), \
                mock.patch.object(tasks._db_scans, "scan_exists", return_value=scan_exists), \
                mock.patch.object(tasks._db_tool_locks, "acquire_tool_lock") as acquire, \
                mock.patch.object(tasks._db_steps, "mark_step_running") as mark:
            result = tasks.run_step_task.run.__func__(fake_self, 2, "example.com", "nikto")
        return result, acquire, mark

    def test_orphan_task_is_ignored_without_touching_resources(self):
        result, acquire, mark = self._run(scan_exists=False)
        self.assertEqual(result, "ORPHAN")
        acquire.assert_not_called()
        mark.assert_not_called()


if __name__ == "__main__":
    unittest.main()
