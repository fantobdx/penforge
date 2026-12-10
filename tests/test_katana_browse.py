"""URLs du crawl katana visitées par le navigateur via le proxy Caido (mode browse).

Lancer : uv run --extra worker python -m unittest tests/test_katana_browse.py -v
"""
import os
import tempfile
import unittest
from unittest import mock

from penforge.pentest import playwright_runner as pr
from penforge.pentest.steps import katana


def _write(lines):
    fd, path = tempfile.mkstemp()
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


class TopCrawlUrlsTest(unittest.TestCase):
    LINES = [
        "https://app.example.com/api/user?id=1&token=x",
        "https://app.example.com/static/app.js",
        "https://other.net/api/x?id=1",
        "https://app.example.com/about",
        "https://app.example.com/admin/users/5?id=5",
    ]

    def _top(self, cap):
        path = _write(self.LINES)
        try:
            with mock.patch.object(katana._runner, "DOMAIN", "example.com"), \
                    mock.patch.object(katana._runner, "BASE_PATH", ""), \
                    mock.patch.object(katana.config, "PLAYWRIGHT_BROWSE_MAX_URLS", cap):
                return katana._top_crawl_urls(path)
        finally:
            os.unlink(path)

    def test_excludes_out_of_scope_and_static_assets(self):
        top = self._top(cap=10)
        self.assertNotIn("https://other.net/api/x?id=1", top)
        self.assertNotIn("https://app.example.com/static/app.js", top)

    def test_ranks_by_relevance_and_caps(self):
        self.assertEqual(self._top(cap=2), [
            "https://app.example.com/api/user?id=1&token=x",
            "https://app.example.com/admin/users/5?id=5",
        ])

    def test_missing_file_returns_empty(self):
        self.assertEqual(katana._top_crawl_urls("/nonexistent/crawl-urls.txt"), [])


class ReadVisitUrlsTest(unittest.TestCase):
    def test_keeps_only_urls_with_target_scheme(self):
        path = _write([
            "https://app.example.com/a",
            "http://app.example.com/b",
            "",
            "https://app.example.com/c",
        ])
        try:
            self.assertEqual(
                pr._read_visit_urls(path, "https://app.example.com/"),
                ["https://app.example.com/a", "https://app.example.com/c"],
            )
        finally:
            os.unlink(path)


class RunBrowseVisitsTest(unittest.TestCase):
    def test_visits_each_crawl_url_through_the_page(self):
        page = mock.MagicMock()
        page.url = "https://app.example.com/"
        visits = ["https://app.example.com/a", "https://app.example.com/b"]
        with mock.patch.object(pr, "_goto", return_value=True) as goto, \
                mock.patch.object(pr, "_internal_links", return_value=[]), \
                mock.patch.object(pr, "_human_scroll"), \
                mock.patch.object(pr, "_human_pause"), \
                mock.patch.object(pr, "_dismiss_consent"):
            pr.run_browse("https://app.example.com/", page, visit_urls=visits)
        called = [c.args[1] for c in goto.call_args_list]
        self.assertEqual(called, ["https://app.example.com/", *visits])

    def test_failed_crawl_url_does_not_stop_the_others(self):
        page = mock.MagicMock()
        page.url = "https://app.example.com/"
        visits = ["https://app.example.com/a", "https://app.example.com/b"]
        with mock.patch.object(pr, "_goto", side_effect=[True, False, True]) as goto, \
                mock.patch.object(pr, "_internal_links", return_value=[]), \
                mock.patch.object(pr, "_human_scroll"), \
                mock.patch.object(pr, "_human_pause"), \
                mock.patch.object(pr, "_dismiss_consent"):
            pr.run_browse("https://app.example.com/", page, visit_urls=visits)
        self.assertEqual(goto.call_count, 3)


if __name__ == "__main__":
    unittest.main()
