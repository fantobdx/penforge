"""Tests unitaires du scope Caido et de la navigation browse.

- caido._merge_allowlist : l'allowlist du scope est complétée sans écraser les entrées existantes.
- steps.playwright_steps._adopted_hosts : hôtes adoptés lus dans le rapport playwright-browse.txt.
- playwright_runner._in_scope : un hôte adopté est dans le scope, pas un domaine tiers.

Lancer : python3 -m unittest tests/test_caido_scope.py -v
(depuis le venv du projet où `penforge` est installé).
"""

import unittest

from penforge.pentest import caido
from penforge.pentest import playwright_runner
from penforge.pentest.steps.playwright_steps import _adopted_hosts


class MergeAllowlistTest(unittest.TestCase):
    def test_creation_adds_domain_and_subdomains(self):
        self.assertEqual(
            caido._merge_allowlist([], "example.com", []),
            ["example.com", "*.example.com"],
        )

    def test_union_keeps_existing_entries_and_adds_discovered_hosts(self):
        existing = ["example.com", "*.example.com", "manual.org"]
        merged = caido._merge_allowlist(existing, "example.com", ["api.example.com", "*.api.example.com"])
        self.assertEqual(merged, [
            "example.com", "*.example.com", "manual.org", "api.example.com", "*.api.example.com",
        ])

    def test_idempotent_when_nothing_new(self):
        existing = ["example.com", "*.example.com"]
        self.assertEqual(caido._merge_allowlist(existing, "example.com", []), existing)


class AdoptedHostsTest(unittest.TestCase):
    def test_extracts_adopted_hosts_without_duplicates(self):
        report = (
            "[INFO] Navigation utilisateur simulée : http://a.test/\n"
            "[SCOPE] www.b.test\n"
            "[INFO] Page visitée : http://www.b.test/\n"
            "[SCOPE] www.b.test\n"
            "[WARN] Navigation hors scope bloquée : http://c.test/\n"
        )
        self.assertEqual(_adopted_hosts(report), ["www.b.test"])

    def test_no_adoption_gives_empty_list(self):
        self.assertEqual(_adopted_hosts("[INFO] Browse complete.\n"), [])


class InScopeAdoptionTest(unittest.TestCase):
    def setUp(self):
        self._saved = set(playwright_runner._ADOPTED_HOSTS)

    def tearDown(self):
        playwright_runner._ADOPTED_HOSTS.clear()
        playwright_runner._ADOPTED_HOSTS.update(self._saved)

    def test_adopted_host_and_subdomains_are_in_scope(self):
        target = "http://tonightgirlfriend.com/"
        self.assertFalse(playwright_runner._in_scope("http://tonightsgirlfriend.com/", target))
        playwright_runner._ADOPTED_HOSTS.add("tonightsgirlfriend.com")
        self.assertTrue(playwright_runner._in_scope("http://www.tonightsgirlfriend.com/", target))
        self.assertTrue(playwright_runner._in_scope("https://tonightsgirlfriend.com/x", target))
        self.assertFalse(playwright_runner._in_scope("http://evil.com/", target))


class LaunchOptionsTest(unittest.TestCase):
    PROXY = "http://172.18.0.1:8081"

    def test_browse_through_caido_accepts_mitm_certificate(self):
        opts = playwright_runner._launch_options("browse", self.PROXY)
        self.assertEqual(opts["proxy"], {"server": self.PROXY})
        self.assertIn("--ignore-certificate-errors", opts["args"])

    def test_browse_without_caido_has_no_proxy_nor_flag(self):
        opts = playwright_runner._launch_options("browse", "")
        self.assertNotIn("proxy", opts)
        self.assertNotIn("--ignore-certificate-errors", opts["args"])

    def test_active_modes_unchanged(self):
        for mode in ("dom-xss", "lfi", "rce"):
            opts = playwright_runner._launch_options(mode, self.PROXY)
            self.assertNotIn("proxy", opts)
            self.assertNotIn("--ignore-certificate-errors", opts["args"])


if __name__ == "__main__":
    unittest.main()
