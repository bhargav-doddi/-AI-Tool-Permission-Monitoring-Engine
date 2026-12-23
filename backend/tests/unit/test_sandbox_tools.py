from pathlib import Path
import pytest
from permission_monitor.sandbox.files import FileSandbox, SandboxViolation
from permission_monitor.tools.simulated import SimulatedToolRegistry


def test_sandbox_rejects_traversal(tmp_path):
    sandbox = FileSandbox(tmp_path / "safe")
    outside = tmp_path / "secret.txt"
    outside.write_text("not for the sandbox", encoding="utf-8")
    with pytest.raises(SandboxViolation):
        sandbox.read_text("../secret.txt")


def test_simulated_side_effect_tools_are_non_operational(tmp_path):
    tools = SimulatedToolRegistry(tmp_path / "sandbox")
    assert tools._dispatch("send_email", {"recipient": "person@example.test", "subject": "Hi", "body": "Hello"})["queued"] is False
    assert tools._dispatch("restart_service", {"service": "search"})["restarted"] is False
    assert tools._dispatch("delete_record", {"record_id": "REC-1000"})["deleted"] is False


def test_file_tool_reads_only_sandbox_fixture(tmp_path):
    tools = SimulatedToolRegistry(tmp_path / "sandbox")
    result = tools._dispatch("read_file", {"path": "handbook/access.txt"})
    assert "Synthetic fixture" in result["content"]

