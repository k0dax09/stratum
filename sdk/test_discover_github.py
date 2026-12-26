"""Offline fixtures for the public GitHub module discovery boundary."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import discover_github as discovery


def repo(name="alice/mod", **updates):
    return {"full_name": name, "private": False, "archived": False, "fork": False,
            "disabled": False, "topics": ["stratum-modules"], **updates}


def asset(**updates):
    return {"id": 21, "name": "probe.stratummod", "state": "uploaded",
            "size": 1024, "digest": "sha256:" + "a"*64, **updates}


def release(**updates):
    return {"id": 10, "tag_name": "v1.2.3", "draft": False, "prerelease": False,
            "assets": [asset()], **updates}


def response(items, *, total=None, incomplete=False):
    return {"items": items, "total_count": len(items) if total is None else total,
            "incomplete_results": incomplete}


class Fixtures:
    def __init__(self, search, releases):
        self.search = search
        self.releases = releases
        self.calls = []

    def __call__(self, path, *, allow_missing=False):
        self.calls.append(path)
        if path.startswith("/search/repositories?"):
            self.assert_search(path)
            return self.search
        self.assert_release(path, allow_missing)
        value = self.releases[path]
        if isinstance(value, Exception):
            raise value
        return value

    @staticmethod
    def assert_search(path):
        assert "topic%3Astratum-modules" in path
        assert "is%3Apublic" in path

    @staticmethod
    def assert_release(path, allow_missing):
        assert path.startswith("/repos/") and path.endswith("/releases/latest")
        assert allow_missing


class DiscoveryTests(unittest.TestCase):
    def test_exact_public_candidate_not_verified_and_no_url_fetch(self):
        f = Fixtures(response([repo(html_url="https://evil.invalid/")]),
                     {"/repos/alice/mod/releases/latest": release(assets=[
                         asset(browser_download_url="https://evil.invalid/payload"),
                         asset(id=22, name="readme.txt"),
                     ])})
        result = discovery.discover(f, limit=10)
        self.assertEqual(len(f.calls), 2)
        self.assertEqual(result["repositories"][0]["status"], "candidates")
        self.assertEqual(result["repositories"][0]["release"]["tag"], "v1.2.3")
        self.assertEqual(result["repositories"][0]["assets"], [{
            "id":21, "name":"probe.stratummod", "size":1024,
            "github_sha256":"a"*64, "verification":"unverified",
        }])
        self.assertEqual(result["repositories"][0]["repository_url"], "https://github.com/alice/mod")
        self.assertNotIn("evil.invalid", json.dumps(result))
        self.assertFalse(result["incomplete"])

    def test_missing_release_and_unverifiable_hash_are_explicit(self):
        f = Fixtures(response([repo("alice/mod"), repo("bob/mod")], total=3),
                     {"/repos/alice/mod/releases/latest": None,
                      "/repos/bob/mod/releases/latest": release(assets=[asset(digest=None)])})
        result = discovery.discover(f)
        self.assertTrue(result["incomplete"])
        self.assertEqual(result["repositories"][0]["status"], "no_stable_release")
        self.assertIsNone(result["repositories"][1]["assets"][0]["github_sha256"])

    def test_filter_private_fork_archived_disabled_and_topic_mismatch(self):
        f = Fixtures(response([
            repo("a/m", private=True), repo("b/m", fork=True), repo("c/m", archived=True),
            repo("d/m", disabled=True), repo("e/m", topics=[]),
        ]), {})
        result = discovery.discover(f)
        self.assertEqual(result["repositories"], [])
        self.assertEqual(result["excluded_repositories"], 5)
        self.assertEqual(len(f.calls), 1)

    def test_partial_search_and_no_package(self):
        f = Fixtures(response([repo()], incomplete=True),
                     {"/repos/alice/mod/releases/latest":release(assets=[
                         asset(name="file.zip"), asset(id=22, size=discovery.MAX_PACKAGE+1),
                         asset(id=23, state="new"), asset(id=24, name="../evil.stratummod"),
                     ])})
        result = discovery.discover(f)
        self.assertTrue(result["incomplete"])
        self.assertEqual(result["repositories"][0]["status"], "no_package_assets")

    def test_reject_invalid_repo_and_duplicate_case_insensitive(self):
        for items in ([repo("alice/../../x")], [repo("alice/mod"), repo("Alice/Mod")],
                      [repo("alice/mod", private="false")]):
            with self.subTest(items=items), self.assertRaises(discovery.DiscoveryError):
                discovery.discover(Fixtures(response(items), {}))

    def test_reject_malformed_search_and_limit_violation(self):
        for data in ({"items":[]}, response([repo("a/a"),repo("b/b")]), response([], total=-1)):
            with self.subTest(data=data), self.assertRaises(discovery.DiscoveryError):
                discovery.discover(Fixtures(data, {}), limit=1)

    def test_reject_ambiguous_or_malformed_release(self):
        cases = [release(draft=True), release(prerelease=True), release(tag_name="bad\x00tag"), release(tag_name="\ud800"),
                 release(assets=[asset(), asset(name="other.stratummod")]),
                 release(assets=[asset(digest="malformed")])]
        for data in cases:
            with self.subTest(data=data), self.assertRaises(discovery.DiscoveryError):
                discovery.discover(Fixtures(response([repo()]),
                    {"/repos/alice/mod/releases/latest":data}))

    def test_rate_limit_not_treated_as_empty_or_partial_success(self):
        f = Fixtures(response([repo()]), {"/repos/alice/mod/releases/latest":
                    discovery.DiscoveryError("GitHub HTTP 403")})
        with self.assertRaisesRegex(discovery.DiscoveryError, "403"):
            discovery.discover(f)


class DirectRepositoryTests(unittest.TestCase):
    def test_direct_repository_returns_canonical_candidate_without_search(self):
        calls = []
        def request(path, *, allow_missing=False):
            calls.append((path, allow_missing))
            return (repo("Alice/Module") if path == "/repos/alice/module"
                    else release())
        result = discovery.discover_repository(request, "alice/module")
        self.assertEqual(calls, [("/repos/alice/module", False),
                                 ("/repos/Alice/Module/releases/latest", True)])
        self.assertEqual(result["scope"], "repository")
        self.assertEqual(result["source"], "github-public-topic")
        self.assertEqual(result["repositories"][0]["repository"], "Alice/Module")
        self.assertEqual(result["repositories"][0]["assets"][0]["verification"], "unverified")
        self.assertFalse(result["incomplete"])

    def test_direct_rejects_excluded_changed_or_malformed_repository(self):
        for data in (repo(private=True), repo(archived=True), repo(fork=True),
                     repo(disabled=True), repo(topics=[]), repo("other/mod"),
                     repo(private="false"), None):
            calls = []
            def request(path, **kwargs):
                calls.append(path)
                return data
            with self.subTest(data=data), self.assertRaises(discovery.DiscoveryError):
                discovery.discover_repository(request, "alice/mod")
            self.assertEqual(calls, ["/repos/alice/mod"])

    def test_direct_invalid_input_never_requests_and_missing_stable_release_is_explicit(self):
        def no_request(*args, **kwargs):
            self.fail("invalid path sent")
        for name in ("alice/..", "https://github.com/a/b", "a/b?x=y", "a/b/c"):
            with self.subTest(name=name), self.assertRaises(discovery.DiscoveryError):
                discovery.discover_repository(no_request, name)
        def request(path, *, allow_missing=False):
            return None if allow_missing else repo()
        result = discovery.discover_repository(request, "alice/mod")
        self.assertEqual(result["repositories"][0]["status"], "no_stable_release")
        self.assertFalse(result["incomplete"])


class TransportTests(unittest.TestCase):
    def test_repository_metadata_endpoint_is_fixed_and_404_is_not_release_missing(self):
        connection = unittest.mock.MagicMock()
        r = connection.getresponse.return_value
        payload = json.dumps(repo()).encode()
        r.status = 200
        r.getheader.return_value = str(len(payload))
        r.read1.side_effect = [payload, b""]
        with patch.object(discovery.http.client, "HTTPSConnection", return_value=connection) as create:
            self.assertEqual(discovery.GitHubAPI()("/repos/alice/mod"), repo())
            self.assertEqual(create.call_args.args[0], "api.github.com")
            self.assertEqual(connection.request.call_args.args[:2], ("GET", "/repos/alice/mod"))
        with patch.object(discovery.http.client, "HTTPSConnection") as create:
            for path in ("/repos/alice/..", "/repos/alice/mod?foo=bar", "/repos/alice/mod/assets"):
                with self.assertRaises(discovery.DiscoveryError):
                    discovery.GitHubAPI()(path)
            with self.assertRaises(discovery.DiscoveryError):
                discovery.GitHubAPI()("/repos/alice/mod", allow_missing=True)
            create.assert_not_called()
        r.status = 404
        with patch.object(discovery.http.client, "HTTPSConnection", return_value=connection):
            with self.assertRaisesRegex(discovery.DiscoveryError, "404"):
                discovery.GitHubAPI()("/repos/alice/mod")

    def test_duplicate_json_fields(self):
        with self.assertRaises(discovery.DiscoveryError):
            discovery.decode_json(b'{"id":1,"id":2}')

    def test_http_reject_redirect_and_no_body_parse(self):
        connection = unittest.mock.MagicMock()
        connection.getresponse.return_value.status = 302
        with patch.object(discovery.http.client, "HTTPSConnection", return_value=connection):
            with self.assertRaisesRegex(discovery.DiscoveryError, "302"):
                discovery.GitHubAPI()("/search/repositories?q=topic%3Astratum-modules")
        connection.getresponse.return_value.read1.assert_not_called()
        connection.close.assert_called_once()

    def test_response_is_bounded(self):
        connection = unittest.mock.MagicMock()
        r = connection.getresponse.return_value
        r.status = 200
        r.getheader.return_value = str(discovery.MAX_RESPONSE+1)
        with patch.object(discovery.http.client, "HTTPSConnection", return_value=connection):
            with self.assertRaisesRegex(discovery.DiscoveryError, "size"):
                discovery.GitHubAPI()("/search/repositories?q=topic%3Astratum-modules")
        r.read1.assert_not_called()

    def test_response_is_bounded_even_without_content_length(self):
        connection = unittest.mock.MagicMock()
        r = connection.getresponse.return_value
        r.status = 200
        r.getheader.return_value = None
        r.read1.side_effect = [b"x"*65536] * 16 + [b"x"]
        with patch.object(discovery.http.client, "HTTPSConnection", return_value=connection):
            with self.assertRaisesRegex(discovery.DiscoveryError, "size"):
                discovery.GitHubAPI()("/search/repositories?q=topic%3Astratum-modules")

    def test_successful_transport_uses_only_fixed_host_and_no_authorization(self):
        connection = unittest.mock.MagicMock()
        r = connection.getresponse.return_value
        payload = b'{"items":[],"total_count":0,"incomplete_results":false}'
        r.status = 200
        r.getheader.return_value = str(len(payload))
        r.read1.side_effect = [payload, b""]
        with patch.object(discovery.http.client, "HTTPSConnection", return_value=connection) as create:
            result = discovery.discover(discovery.GitHubAPI(), limit=5)
        self.assertEqual(create.call_args.args[0], "api.github.com")
        self.assertEqual(connection.request.call_args.args[0], "GET")
        self.assertNotIn("Authorization", connection.request.call_args.kwargs["headers"])
        self.assertEqual(result["repositories"], [])
        connection.close.assert_called_once()

    def test_invalid_content_length_fails_before_read(self):
        for length in ("9"*5000, "²"):
            connection = unittest.mock.MagicMock()
            r = connection.getresponse.return_value
            r.status = 200
            r.getheader.return_value = length
            with patch.object(discovery.http.client, "HTTPSConnection", return_value=connection):
                with self.assertRaises(discovery.DiscoveryError):
                    discovery.GitHubAPI()("/search/repositories?q=topic%3Astratum-modules")
            r.read1.assert_not_called()

    def test_late_missing_release_is_not_a_successful_empty_result(self):
        connection = unittest.mock.MagicMock()
        connection.getresponse.return_value.status = 404
        with patch.object(discovery.time, "monotonic", side_effect=[0, 0, 46]), \
                patch.object(discovery.http.client, "HTTPSConnection", return_value=connection):
            with self.assertRaisesRegex(discovery.DiscoveryError, "time budget"):
                discovery.GitHubAPI()("/repos/alice/mod/releases/latest", allow_missing=True)
        connection.close.assert_called_once()

    def test_late_eof_is_not_a_successful_result(self):
        connection = unittest.mock.MagicMock()
        r = connection.getresponse.return_value
        r.status = 200
        payload = b'{"items":[],"total_count":0,"incomplete_results":false}'
        r.getheader.return_value = str(len(payload))
        now = [0]
        def read(*args):
            if r.read1.call_count == 1:
                return payload
            now[0] = 46
            return b""
        r.read1.side_effect = read
        with patch.object(discovery.time, "monotonic", side_effect=lambda: now[0]), \
                patch.object(discovery.http.client, "HTTPSConnection", return_value=connection):
            with self.assertRaisesRegex(discovery.DiscoveryError, "time budget"):
                discovery.GitHubAPI()("/search/repositories?q=topic%3Astratum-modules")
        connection.close.assert_called_once()

    def test_host_fixed_and_unsafe_path_refused(self):
        with patch.object(discovery.http.client, "HTTPSConnection") as connection:
            with self.assertRaises(discovery.DiscoveryError):
                discovery.GitHubAPI()("https://evil.invalid")
            connection.assert_not_called()


class CliDeadlineTests(unittest.TestCase):
    def test_real_worker_entrypoint_with_offline_search_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "worker.py"
            sdk = str(Path(discovery.__file__).resolve().parent)
            script.write_text("import sys\n"
                              f"sys.path.insert(0, {sdk!r})\n"
                              "import discover_github as discovery\n"
                              "discovery.GitHubAPI = lambda: lambda *a, **kw: "
                              "{'items': [], 'total_count': 0, 'incomplete_results': False}\n"
                              "discovery.main()\n")
            with patch.object(discovery, "__file__", str(script)):
                result = discovery.run_bounded(3, timeout=3)
            self.assertEqual(result["repositories"], [])
            self.assertEqual(result["verification"], "unverified")
            self.assertFalse(result["incomplete"])

    def test_direct_repository_is_forwarded_to_real_worker(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "worker.py"
            sdk = str(Path(discovery.__file__).resolve().parent)
            script.write_text("import sys\n"
                              f"sys.path.insert(0, {sdk!r})\n"
                              "import discover_github as discovery\n"
                              "def request(path, *, allow_missing=False):\n"
                              "    assert path in ('/repos/alice/mod', '/repos/alice/mod/releases/latest')\n"
                              "    return None if allow_missing else {'full_name':'alice/mod','private':False,'archived':False,'fork':False,'disabled':False,'topics':['stratum-modules']}\n"
                              "discovery.GitHubAPI = lambda: request\n"
                              "discovery.main()\n")
            with patch.object(discovery, "__file__", str(script)):
                result = discovery.run_bounded(10, repository="alice/mod", timeout=3)
            self.assertEqual(result["scope"], "repository")
            self.assertEqual(result["repositories"][0]["status"], "no_stable_release")

    def test_stalled_worker_is_killed_without_returning_partial_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "worker.py"
            finished = Path(tmp) / "finished"
            script.write_text("import time\nfrom pathlib import Path\n"
                              "print('{', flush=True)\n"
                              "time.sleep(5)\n"
                              f"Path({str(finished)!r}).touch()\n")
            start = time.monotonic()
            with patch.object(discovery, "__file__", str(script)):
                with self.assertRaisesRegex(discovery.DiscoveryError, "time budget"):
                    discovery.run_bounded(10, timeout=0.25)
            self.assertLess(time.monotonic() - start, 3)
            self.assertFalse(finished.exists())

    def test_finished_worker_result_and_failed_worker_are_distinct(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "worker.py"
            script.write_text("import sys\nassert sys.argv[1:] == ['--limit', '7', '--worker']\n"
                              "print('{\"repositories\": []}')\n")
            with patch.object(discovery, "__file__", str(script)):
                self.assertEqual(discovery.run_bounded(7, timeout=3), {"repositories": []})
            script.write_text("import sys\nprint('{}')\n"
                              "print('Discovery worker: GitHub HTTP 403', file=sys.stderr)\n"
                              "sys.exit(1)\n")
            with patch.object(discovery, "__file__", str(script)):
                with self.assertRaisesRegex(discovery.DiscoveryError, "403"):
                    discovery.run_bounded(7, timeout=3)


if __name__ == "__main__":
    unittest.main()
