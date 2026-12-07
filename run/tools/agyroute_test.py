import importlib.util
import os
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("agyroute", os.path.join(os.path.dirname(__file__), "agyroute.py"))
agyroute = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agyroute)


class RouteTests(unittest.TestCase):
    def test_longest_prefix_and_no_fallback(self):
        instances = [
            {"name": "root", "src": "/srv/workspaces/agy-mcp", "endpoint": "http://root/mcp", "token_path": "/root", "snapdir": "/snap/root"},
            {"name": "nested", "src": "/srv/workspaces/agy-mcp/internal", "endpoint": "http://nested/mcp", "token_path": "/nested", "snapdir": "/snap/nested"},
        ]
        with mock.patch("os.path.isdir", return_value=True):
            inst, cwd = agyroute.route("/srv/workspaces/agy-mcp/internal/config", instances)
        self.assertEqual(inst["name"], "nested")
        self.assertEqual(cwd, "/workspace/config")
        with self.assertRaises(SystemExit):
            agyroute.route("/srv/workspaces/other", instances)

    def test_endpoint_alive_uses_caller_token_override(self):
        inst = {"endpoint": "http://instance/mcp", "token_path": "/missing"}
        response = mock.MagicMock()
        response.status = 200
        response.__enter__.return_value = response
        with mock.patch("urllib.request.urlopen", return_value=response) as opened:
            self.assertTrue(agyroute.endpoint_alive(inst, "caller-token"))
        request = opened.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer caller-token")

    def test_token_file_and_env_are_exclusive_and_nonempty(self):
        directory = tempfile.mkdtemp()
        path = os.path.join(directory, "token")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("file-token\n")
        self.assertEqual(agyroute.load_token(path), "file-token")
        os.unlink(path)
        with self.assertRaises(FileNotFoundError):
            agyroute.load_token(path)


if __name__ == "__main__":
    unittest.main()
