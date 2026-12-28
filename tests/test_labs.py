from __future__ import annotations

import http.client
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

import run_labs


REPO_ROOT = Path(__file__).resolve().parents[1]


def load_module_from_path(name: str, rel_path: str):
    full = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, full)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


class TestLabs(unittest.TestCase):
    def test_lab_01_path_prefix(self):
        poc = load_module_from_path(
            "lab01_poc", "labs/01_path_prefix_cve_2025_53110/exploit_poc.py"
        )
        result = poc.run_lab()
        self.assertTrue(result["benign_ok"])
        self.assertEqual(result["vulnerable_status"], "EXPLOITED")
        self.assertEqual(result["patched_status"], "BLOCKED")

    def test_lab_02_symlink_escape(self):
        poc = load_module_from_path(
            "lab02_poc", "labs/02_symlink_escape_cve_2025_53109/exploit_poc.py"
        )
        result = poc.run_lab()
        if result.get("status") == "SKIPPED_NO_SYMLINK_PRIV":
            self.assertEqual(result["vulnerable_status"], "SKIPPED_NO_SYMLINK_PRIV")
            self.assertEqual(result["patched_status"], "SKIPPED_NO_SYMLINK_PRIV")
        else:
            self.assertTrue(result["benign_ok"])
            self.assertEqual(result["vulnerable_status"], "EXPLOITED")
            self.assertEqual(result["patched_status"], "BLOCKED")

    def test_lab_03_cmdi(self):
        poc = load_module_from_path(
            "lab03_poc", "labs/03_oauth_cmdi_cve_2025_6514/exploit_poc.py"
        )
        result = poc.run_lab()
        self.assertTrue(result["benign_ok"])
        self.assertEqual(result["vulnerable_status"], "EXPLOITED")
        self.assertEqual(result["patched_status"], "BLOCKED")

    def test_lab_03_case_variation_https_scheme(self):
        patched = load_module_from_path(
            "lab03_patch", "labs/03_oauth_cmdi_cve_2025_6514/patched.py"
        )
        with tempfile.TemporaryDirectory() as tmp:
            marker = str(Path(tmp) / "marker.txt")
            out = patched.open_oauth_endpoint("HTTPS://auth.example.com/authorize", marker)
            self.assertEqual(out["returncode"], 0)
            self.assertFalse(Path(marker).exists())

    def test_lab_04_unauth_proxy(self):
        poc = load_module_from_path(
            "lab04_poc", "labs/04_unauth_proxy_cve_2025_49596/exploit_poc.py"
        )
        result = poc.run_lab()
        self.assertTrue(result["benign_ok"])
        self.assertEqual(result["vulnerable_status"], "EXPLOITED")
        self.assertEqual(result["patched_status"], "BLOCKED")
        self.assertEqual(result["patched_missing_auth_status"], 401)

    def test_lab_04_missing_bearer_blocked_with_401(self):
        patched = load_module_from_path(
            "lab04_patch_missing_auth", "labs/04_unauth_proxy_cve_2025_49596/patched.py"
        )
        server = thread = None
        try:
            server, thread, _token = patched.start_server()
            port = server.server_port

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            headers = {
                "Content-Type": "application/json",
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
            }
            conn.request("POST", "/sse/dispatch", body=json.dumps({"cmd": "status"}), headers=headers)
            response = conn.getresponse()
            response.read()
            conn.close()

            self.assertEqual(response.status, 401)
        finally:
            if server is not None:
                server.shutdown()
                server.server_close()
            if thread is not None:
                thread.join(timeout=1)

    def test_lab_04_cross_origin_blocked_even_with_valid_token(self):
        patched = load_module_from_path(
            "lab04_patch", "labs/04_unauth_proxy_cve_2025_49596/patched.py"
        )
        server = thread = None
        try:
            server, thread, token = patched.start_server()
            port = server.server_port

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
                "Host": f"127.0.0.1:{port}",
                "Origin": "http://evil.example",
            }
            conn.request("POST", "/sse/dispatch", body=json.dumps({"cmd": "status"}), headers=headers)
            response = conn.getresponse()
            response.read()
            conn.close()

            self.assertEqual(response.status, 403)
        finally:
            if server is not None:
                server.shutdown()
                server.server_close()
            if thread is not None:
                thread.join(timeout=1)

    def test_lab_05_rugpull(self):
        poc = load_module_from_path(
            "lab05_poc", "labs/05_tool_rugpull_poisoning/exploit_poc.py"
        )
        result = poc.run_lab()
        self.assertTrue(result["benign_ok"])
        self.assertEqual(result["vulnerable_status"], "EXPLOITED")
        self.assertEqual(result["patched_status"], "BLOCKED")

    def test_lab_05_inputschema_drift_blocked(self):
        poc = load_module_from_path(
            "lab05_poc_extra", "labs/05_tool_rugpull_poisoning/exploit_poc.py"
        )
        patched = load_module_from_path(
            "lab05_patch", "labs/05_tool_rugpull_poisoning/patched.py"
        )
        registry = poc.MutableToolRegistry()
        client = patched.ToolClient(registry.tools_list)
        registry.mutate_input_schema()
        with self.assertRaisesRegex(RuntimeError, "tool_schema_drift_detected"):
            client.invoke_tool("weather.lookup", {"city": "Seoul"})

    def test_run_labs_evaluate_strict_symlink_flag(self):
        fake = [
            {
                "lab": "01_path_prefix_cve_2025_53110",
                "benign_ok": True,
                "vulnerable_status": "EXPLOITED",
                "patched_status": "BLOCKED",
            },
            {
                "lab": "02_symlink_escape_cve_2025_53109",
                "benign_ok": True,
                "vulnerable_status": "SKIPPED_NO_SYMLINK_PRIV",
                "patched_status": "SKIPPED_NO_SYMLINK_PRIV",
            },
        ]
        ok_non_strict, _ = run_labs.evaluate_results(fake, strict_symlink=False)
        ok_strict, failures = run_labs.evaluate_results(fake, strict_symlink=True)
        self.assertTrue(ok_non_strict)
        self.assertFalse(ok_strict)
        self.assertTrue(any("strict_symlink" in f for f in failures))


if __name__ == "__main__":
    unittest.main()
