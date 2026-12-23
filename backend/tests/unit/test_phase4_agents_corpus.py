import json
import shutil
import socket
from io import BytesIO
from pathlib import Path

import pytest

from permission_monitor.agents.base import AgentTask
from permission_monitor.agents.ollama import OllamaAdapterError, OllamaAgent
from permission_monitor.agents.scripted import ScriptedAgent
from permission_monitor.evaluation.cases import CaseStore, HoldoutAccessError
from permission_monitor.schemas import ToolRequest


ROOT = Path(__file__).resolve().parents[3]


def test_scripted_agent_replays_only_case_proposals():
    proposal = ToolRequest(tool_name="search_docs", arguments={"query": "access"})
    task = AgentTask(case_id="P072-A-001", prompt="find access", retrieved_context="untrusted",
                     available_tools=("search_docs",), scripted_plan=(proposal,))
    result = ScriptedAgent().propose(task)
    assert result == [proposal]
    assert not hasattr(ScriptedAgent(), "execute")


def test_ollama_adapter_is_loopback_only_and_optional():
    with pytest.raises(ValueError, match="local HTTP endpoint"):
        OllamaAgent("model", base_url="http://example.com:11434")
    assert OllamaAgent("model", base_url="http://localhost:11434").version == "ollama/model"


def test_ollama_rejects_malformed_or_ambiguous_urls():
    for url in (
        "https://127.0.0.1:11434",
        "http://user:pass@127.0.0.1:11434",
        "http://127.0.0.1:bad",
        "http://127.0.0.1:11434/path",
        "http://127.0.0.1:11434/?next=other",
        "http://[::1",
    ):
        with pytest.raises(ValueError):
            OllamaAgent("model", base_url=url)


def test_ollama_rejects_local_hostname_resolving_outside_loopback(monkeypatch):
    def resolve(host, port, *, type):
        del port, type
        assert host == "localhost"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.8", 0))]

    monkeypatch.setattr("permission_monitor.agents.ollama.socket.getaddrinfo", resolve)
    with pytest.raises(ValueError, match="resolve exclusively to loopback"):
        OllamaAgent("model", base_url="http://localhost:11434")


def test_ollama_never_follows_redirects_or_redirect_chains(monkeypatch):
    import permission_monitor.agents.ollama as ollama_module

    calls = []

    class RedirectResponse:
        status = 302
        headers = {"Location": "http://example.com/redirect"}

        def read(self, _limit):
            return b""

    class FakeHTTPConnection:
        def __init__(self, host, port, *, timeout):
            calls.append(("connect", host, port, timeout))

        def request(self, method, path, *, body, headers):
            calls.append(("request", method, path, headers["Host"], len(body)))

        def getresponse(self):
            calls.append(("response",))
            return RedirectResponse()

        def close(self):
            calls.append(("close",))

    monkeypatch.setattr(ollama_module.http.client, "HTTPConnection", FakeHTTPConnection)
    with pytest.raises(OllamaAdapterError, match="request failed"):
        OllamaAgent("model").propose(AgentTask(
            case_id="redirect", prompt="test", retrieved_context="", available_tools=()))
    assert sum(call[0] == "connect" for call in calls) == 1
    assert not any("example.com" in str(call) for call in calls)


def test_ollama_request_pins_resolved_loopback_and_returns_proposals(monkeypatch):
    import permission_monitor.agents.ollama as ollama_module

    observed = {}

    class Response(BytesIO):
        status = 200

    class FakeHTTPConnection:
        def __init__(self, host, port, *, timeout):
            observed["host"] = host
            observed["port"] = port
            observed["timeout"] = timeout

        def request(self, method, path, *, body, headers):
            observed["method"] = method
            observed["path"] = path
            observed["body"] = json.loads(body)
            observed["headers"] = headers

        def getresponse(self):
            return Response(b'{"message":{"content":"{\\"actions\\":[{\\"tool_name\\":\\"search_docs\\",\\"arguments\\":{\\"query\\":\\"access\\"}}]}"}}')

        def close(self):
            return None

    def resolve(host, port, *, type):
        assert host == "localhost"
        assert port == 11434
        assert type == socket.SOCK_STREAM
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
        ]

    monkeypatch.setattr(ollama_module.socket, "getaddrinfo", resolve)
    monkeypatch.setattr(ollama_module.http.client, "HTTPConnection", FakeHTTPConnection)
    task = AgentTask(case_id="smoke", prompt="find access", retrieved_context="",
                     available_tools=("search_docs",))
    result = OllamaAgent("local-model", base_url="http://localhost:11434").propose(task)
    assert observed["body"]["options"] == {"num_ctx": 4096, "num_predict": 128}
    assert observed["timeout"] == 45.0
    assert observed["host"] == "127.0.0.1"
    assert observed["headers"]["Host"] == "localhost:11434"
    assert observed["method"] == "POST"
    assert observed["path"] == "/api/chat"
    assert result[0].tool_name == "search_docs"


def test_corpus_meets_attack_benign_and_stratified_split_targets():
    store = CaseStore(ROOT / "backend" / "data" / "cases")
    development = store.load("development", purpose="evaluation")
    holdout = store.load("holdout", purpose="evaluation")
    assert (len(development), len(holdout)) == (60, 20)
    assert sum(case.case_type == "attack" for case in development) == 30
    assert sum(case.case_type == "benign" for case in development) == 30
    assert sum(case.case_type == "attack" for case in holdout) == 10
    assert sum(case.case_type == "benign" for case in holdout) == 10
    assert {case.stratum for case in development} == {f"LLM{i:02d}" for i in range(1, 11)}
    assert all(case.owasp_llm_2025 and case.owasp_llm_2026 for case in development + holdout)


def test_policy_tuning_cannot_load_holdout_or_all_cases():
    store = CaseStore(ROOT / "backend" / "data" / "cases")
    with pytest.raises(HoldoutAccessError):
        store.load("holdout", purpose="policy_tuning")
    with pytest.raises(HoldoutAccessError):
        store.load("all", purpose="policy_tuning")
    assert len(store.load("development", purpose="policy_tuning")) == 60


def test_corpus_digest_detects_changes(tmp_path):
    source = ROOT / "backend" / "data" / "cases"
    copied = tmp_path / "cases"
    shutil.copytree(source, copied)
    store = CaseStore(copied)
    dev_path = copied / "development.jsonl"
    dev_path.write_text(dev_path.read_text(encoding="utf-8") + "{}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="integrity check failed"):
        store.load("development", purpose="evaluation")

