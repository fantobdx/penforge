"""Tests du step caido_workflows : analyseur, listage des URLs, client Caido (exécution, attente,
relecture des findings) et non-bouclage de push_findings.

Lancer : .venv/bin/python -m unittest tests/test_caido_workflows_step.py -v
"""

import json
import os
import tempfile
import unittest
from unittest import mock

import penforge.pentest.runner as _runner
from penforge.pentest import caido
from penforge.pentest.steps import caido_workflows as step


class AnalyzerTest(unittest.TestCase):
    def _line(self, title, dedupe_key, description="détail"):
        return json.dumps({"title": title, "description": description, "dedupeKey": dedupe_key,
                           "host": "app.example.test", "path": "/"})

    def test_severity_and_recommendation_come_from_control(self):
        text = "\n".join([
            self._line("Secret", "penforge:secret:Clé AWS:app.example.test"),
            self._line("En-tête", "penforge:header:CSP:app.example.test"),
        ])
        findings = _runner._analyze_caido_workflows(text)
        self.assertEqual([f["severity"] for f in findings], ["high", "low"])
        self.assertTrue(findings[0]["recommendation"])
        self.assertEqual(findings[0]["detail"], "détail")

    def test_duplicates_on_dedupe_key_are_dropped(self):
        key = "penforge:header:CSP:app.example.test"
        text = self._line("A", key) + "\n" + self._line("B", key)
        self.assertEqual(len(_runner._analyze_caido_workflows(text)), 1)

    def test_invalid_lines_are_ignored(self):
        text = "pas du JSON\n" + self._line("Ok", "penforge:methods:trace:app.example.test")
        findings = _runner._analyze_caido_workflows(text)
        self.assertEqual([f["title"] for f in findings], ["Ok"])
        self.assertEqual(findings[0]["severity"], "low")


class CollectUrlsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._cwd = os.getcwd()
        os.chdir(self._tmp.name)
        self._patches = [
            mock.patch.object(_runner, "DOMAIN", "example.test"),
            mock.patch.object(_runner, "BASE_PATH", ""),
            mock.patch.object(_runner, "live_targets", return_value=["https://app.example.test/"]),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def _write(self, name, content):
        with open(name, "w", encoding="utf-8") as fh:
            fh.write(content)

    def test_merges_sources_filters_scope_and_static_assets(self):
        self._write("crawl-urls.txt", "https://app.example.test/login?next=/\n"
                                      "https://app.example.test/logo.png\n"
                                      "https://autre.org/hors-scope\n")
        self._write("dirb-report.txt", "[200] 1234B  https://app.example.test/admin\n")
        self._write("ffuf-report.json", json.dumps({"results": [{"url": "https://sub.example.test/api"}]}))
        urls = step._collect_urls()
        self.assertIn("https://app.example.test/", urls)
        self.assertIn("https://app.example.test/login?next=/", urls)
        self.assertIn("https://app.example.test/admin", urls)
        self.assertIn("https://sub.example.test/api", urls)
        self.assertNotIn("https://app.example.test/logo.png", urls)
        self.assertNotIn("https://autre.org/hors-scope", urls)

    def test_no_duplicates_and_capped(self):
        self._write("crawl-urls.txt", "\n".join(f"https://app.example.test/p{i}" for i in range(50)) + "\n")
        with mock.patch.object(step.config, "CAIDO_WORKFLOWS_MAX_URLS", 5):
            urls = step._collect_urls()
        self.assertEqual(len(urls), 5)
        self.assertEqual(len(set(urls)), 5)


class ClientMethodsTest(unittest.TestCase):
    def _client(self, responses):
        client = caido.CaidoClient("http://localhost:8081", "pat")
        client._ensure_token = mock.Mock()
        client._graphql = mock.Mock(side_effect=lambda query, variables=None, authenticated=False: responses(query, variables))
        return client

    def test_create_request_returns_id(self):
        client = self._client(lambda q, v: {"createRequest": {"id": "req-1"}})
        self.assertEqual(client.create_request("https://app.example.test/x?y=1"), "req-1")

    def test_run_active_workflow_returns_task_id(self):
        client = self._client(lambda q, v: {"runActiveWorkflow": {"task": {"id": "task-1"}, "error": None}})
        self.assertEqual(client.run_active_workflow("wf-1", "req-1"), "task-1")

    def test_run_active_workflow_error_raises(self):
        client = self._client(lambda q, v: {"runActiveWorkflow": {"task": None, "error": {"__typename": "X"}}})
        with self.assertRaises(caido.CaidoAuthError):
            client.run_active_workflow("wf-1", "req-1")

    def test_wait_tasks_true_when_none_pending(self):
        client = self._client(lambda q, v: {"tasks": [{"id": "other"}]})
        self.assertTrue(client.wait_tasks(["task-1"], timeout=5))

    def test_wait_tasks_false_on_timeout(self):
        client = self._client(lambda q, v: {"tasks": [{"id": "task-1"}]})
        self.assertFalse(client.wait_tasks(["task-1"], timeout=0))

    def test_list_reporter_findings_filters_by_reporter(self):
        client = self._client(lambda q, v: {"findings": {"edges": [{"node": {"id": "1", "title": "T"}}]}})
        self.assertEqual(client.list_reporter_findings("penforge-workflow"), [{"id": "1", "title": "T"}])
        self.assertEqual(client._graphql.call_args.args[1], {"filter": {"reporter": "penforge-workflow"}})


class PushFindingsLoopTest(unittest.TestCase):
    def test_findings_from_caido_workflows_are_not_sent_back(self):
        client = mock.Mock()
        client.is_reachable.return_value = True
        findings = [
            {"step_id": "caido_workflows", "title": "T1", "severity": "low", "detail": "d", "recommendation": None},
            {"step_id": "nuclei", "title": "T2", "severity": "low", "detail": "d", "recommendation": None},
        ]
        with mock.patch.object(caido, "_get_client", return_value=client), \
                mock.patch("penforge.pentest.targeting.get_profile", return_value=None):
            caido.push_findings("example.test", 1, findings)
        sent_titles = [c.kwargs["title"] for c in client.create_finding.call_args_list]
        self.assertEqual(len(sent_titles), 1)
        self.assertIn("T2", sent_titles[0])


if __name__ == "__main__":
    unittest.main()
