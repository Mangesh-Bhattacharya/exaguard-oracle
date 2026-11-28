"""The AI layer must degrade gracefully and never alter a finding."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from exaguard.ai import AIAdvisor
from exaguard.ai.backends import HeuristicBackend, OllamaBackend, available_backends
from exaguard.checks import run_all
from exaguard.core.collector import Collector
from exaguard.core.model import Assessment
from exaguard.core.platform_info import detect_host

MOCK_REPLY = ("RISK SUMMARY\nA mock briefing long enough to clear the minimum length that the "
              "advisor requires before it accepts model output instead of falling back.\n\n"
              "REMEDIATION ORDER\n1. [EXA-ILOM-001] Replace defaults.\n\nCOVERAGE GAPS\nNone.")


def demo_assessment():
    host = detect_host()
    a = Assessment(host=host.to_dict(), started_at="t", mode="demo", tool_version="test")
    a.findings, a.errors = run_all(Collector(mode="demo"), host)
    return a


class _Handler(BaseHTTPRequestHandler):
    behaviour = "ok"
    last_request = {}

    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/tags":
            self._json({"models": [{"name": "qwen2.5:3b-instruct"}]})
        else:
            self._json({}, 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        _Handler.last_request = json.loads(self.rfile.read(n) or b"{}")
        if _Handler.behaviour == "garbage":
            self._json({"message": {"content": "hi"}})          # too short to accept
        elif _Handler.behaviour == "broken":
            self.send_response(500)
            self.end_headers()
        else:
            self._json({"message": {"content": MOCK_REPLY}})


class MockOllama:
    def __enter__(self):
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class TestFallback(unittest.TestCase):
    def test_heuristic_is_always_available(self):
        self.assertTrue(HeuristicBackend().is_available())

    def test_unreachable_runtime_falls_back(self):
        advisor = AIAdvisor(prefer="ollama", url="http://127.0.0.1:1")
        self.assertFalse(advisor.is_model_backed)
        self.assertIn("heuristic", advisor.name)

    def test_disabled_flag_uses_heuristic(self):
        self.assertFalse(AIAdvisor(enabled=False).is_model_backed)

    def test_heuristic_briefing_has_all_three_sections(self):
        text = AIAdvisor(enabled=False).summarise(demo_assessment())
        for section in ("RISK SUMMARY", "REMEDIATION ORDER", "COVERAGE GAPS"):
            self.assertIn(section, text)

    def test_heuristic_briefing_names_the_worst_finding(self):
        a = demo_assessment()
        text = AIAdvisor(enabled=False).summarise(a)
        worst = a.top_findings(1)[0]
        self.assertIn(worst.check_id, text)

    def test_available_backends_always_lists_heuristic(self):
        names = [b["name"] for b in available_backends()]
        self.assertIn("heuristic", names)


class TestModelBacked(unittest.TestCase):
    def test_model_output_is_used(self):
        _Handler.behaviour = "ok"
        with MockOllama() as srv:
            advisor = AIAdvisor(prefer="ollama", url=srv.url)
            advisor.backend = OllamaBackend(host=srv.url, model="qwen2.5:3b-instruct")
            text = advisor.summarise(demo_assessment())
        self.assertIn("mock briefing", text)

    def test_evidence_withheld_by_default(self):
        _Handler.behaviour = "ok"
        with MockOllama() as srv:
            advisor = AIAdvisor(prefer="ollama", url=srv.url, include_evidence=False)
            advisor.backend = OllamaBackend(host=srv.url, model="m")
            advisor.summarise(demo_assessment())
        sent = _Handler.last_request["messages"][1]["content"]
        self.assertNotIn("PermitRootLogin yes", sent)
        self.assertIn("EXA-OS-001", sent)

    def test_evidence_sent_when_opted_in(self):
        _Handler.behaviour = "ok"
        with MockOllama() as srv:
            advisor = AIAdvisor(prefer="ollama", url=srv.url, include_evidence=True)
            advisor.backend = OllamaBackend(host=srv.url, model="m")
            advisor.summarise(demo_assessment())
        sent = _Handler.last_request["messages"][1]["content"]
        self.assertIn("PermitRootLogin yes", sent)

    def test_server_error_falls_back_with_a_note(self):
        _Handler.behaviour = "broken"
        with MockOllama() as srv:
            advisor = AIAdvisor(prefer="ollama", url=srv.url)
            advisor.backend = OllamaBackend(host=srv.url, model="m")
            text = advisor.summarise(demo_assessment())
        self.assertIn("RISK SUMMARY", text)
        self.assertIn("could not be reached", text)

    def test_too_short_output_falls_back_with_a_note(self):
        _Handler.behaviour = "garbage"
        with MockOllama() as srv:
            advisor = AIAdvisor(prefer="ollama", url=srv.url)
            advisor.backend = OllamaBackend(host=srv.url, model="m")
            text = advisor.summarise(demo_assessment())
        self.assertIn("no usable output", text)

    def test_advisor_never_changes_a_finding(self):
        _Handler.behaviour = "ok"
        a = demo_assessment()
        before = [(f.check_id, f.status, f.severity) for f in a.findings]
        with MockOllama() as srv:
            advisor = AIAdvisor(prefer="ollama", url=srv.url)
            advisor.backend = OllamaBackend(host=srv.url, model="m")
            advisor.annotate(a, limit=3)
            advisor.summarise(a)
        after = [(f.check_id, f.status, f.severity) for f in a.findings]
        self.assertEqual(before, after)

    def test_annotation_targets_the_worst_findings(self):
        _Handler.behaviour = "ok"
        a = demo_assessment()
        with MockOllama() as srv:
            advisor = AIAdvisor(prefer="ollama", url=srv.url)
            advisor.backend = OllamaBackend(host=srv.url, model="m")
            n = advisor.annotate(a, limit=2)
        self.assertEqual(n, 2)
        annotated = [f.check_id for f in a.findings if f.ai_analysis]
        self.assertEqual(annotated, [f.check_id for f in a.top_findings(2)])


class TestModelPreference(unittest.TestCase):
    def test_preferred_small_model_wins(self):
        pick = OllamaBackend._pick(["llama3.1:70b", "qwen2.5:3b-instruct", "codellama:13b"])
        self.assertEqual(pick, "qwen2.5:3b-instruct")

    def test_falls_back_to_first_installed_model(self):
        self.assertEqual(OllamaBackend._pick(["some-custom-model:latest"]),
                         "some-custom-model:latest")

    def test_no_models_means_no_pick(self):
        self.assertIsNone(OllamaBackend._pick([]))


if __name__ == "__main__":
    unittest.main()
