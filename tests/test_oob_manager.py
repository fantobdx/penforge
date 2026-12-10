"""Tests unitaires de la recréation des conteneurs OOB (web/oob_manager.py).

Un conteneur OOB arrêté garde l'ID de son réseau d'origine : après recréation du projet compose, Docker
refuse de le démarrer. _remove_stopped doit donc le supprimer, jamais le redémarrer.

Lancer : python3 -m unittest tests/test_oob_manager.py -v
(depuis un environnement avec docker, psycopg2 et redis installés).
"""

import types
import unittest
from unittest import mock

from penforge.web import oob_manager


class _NotFound(Exception):
    pass


def _fake_docker_module():
    errors = types.SimpleNamespace(NotFound=_NotFound)
    return types.SimpleNamespace(errors=errors)


class RemoveStoppedTest(unittest.TestCase):
    def setUp(self):
        self._saved = oob_manager.docker_sdk
        oob_manager.docker_sdk = _fake_docker_module()

    def tearDown(self):
        oob_manager.docker_sdk = self._saved

    def _client(self, container):
        client = mock.Mock()
        if container is None:
            client.containers.get.side_effect = _NotFound()
        else:
            client.containers.get.return_value = container
        return client

    def test_missing_container_is_reported_as_absent(self):
        client = self._client(None)
        self.assertFalse(oob_manager._remove_stopped(client, "wapiti-endpoint"))

    def test_stopped_container_is_removed_not_started(self):
        container = mock.Mock(status="exited")
        client = self._client(container)
        self.assertFalse(oob_manager._remove_stopped(client, "wapiti-endpoint"))
        container.remove.assert_called_once_with(force=True)
        container.start.assert_not_called()

    def test_running_container_is_kept(self):
        container = mock.Mock(status="running")
        client = self._client(container)
        self.assertTrue(oob_manager._remove_stopped(client, "cloudflared"))
        container.remove.assert_not_called()
        container.start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
