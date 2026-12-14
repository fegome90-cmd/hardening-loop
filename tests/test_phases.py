"""Unit tests for individual hardening loop phases."""

import os
import tempfile

import pytest

from hardening_loop.models import PhaseName, VerificationStatus
from hardening_loop.phases import (
    CodifyPhase,
    DeletePhase,
    QuestionPhase,
    SimplifyPhase,
    VerifyPhase,
)

SAMPLE_CODE = """
#!/usr/bin/env python3
import subprocess

def execute(fn, params):
    \"\"\"Execute tool call.\"\"\"
    if fn == "bash":
        cmd = params.get("command", "")
        subprocess.run(["/bin/zsh", "-c", cmd], cwd="/Users/felipe_gonzalez/Developer/examen_grado")
    elif fn == "read":
        with open(params.get("file_path")) as f:
            return f.read()

def main():
    pass
"""


@pytest.fixture
def temp_target():
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(SAMPLE_CODE)
        path = f.name
    yield path
    if os.path.exists(path):
        os.remove(path)


def test_question_phase(temp_target):
    phase = QuestionPhase()
    with tempfile.TemporaryDirectory() as out_dir:
        envelope = phase.run(temp_target, {}, out_dir)
        assert envelope.phase == PhaseName.QUESTION
        assert envelope.status == VerificationStatus.PASS
        payload = envelope.artifact.payload
        assert payload["total_requirements_audited"] > 0


def test_delete_phase(temp_target):
    phase = DeletePhase()
    with tempfile.TemporaryDirectory() as out_dir:
        envelope = phase.run(temp_target, {}, out_dir)
        assert envelope.phase == PhaseName.DELETE
        assert envelope.status == VerificationStatus.PASS
        payload = envelope.artifact.payload
        assert payload["deletion_candidates_count"] >= 2
        assert "diff_patch" in payload
        assert "rollback_reference" in payload
        assert payload["diff_patch"] == ""
        assert "No patch or rollback was executed" in envelope.runtime.checks


def test_simplify_phase(temp_target):
    phase = SimplifyPhase()
    with tempfile.TemporaryDirectory() as out_dir:
        envelope = phase.run(temp_target, {}, out_dir)
        assert envelope.phase == PhaseName.SIMPLIFY
        assert envelope.status == VerificationStatus.PASS
        payload = envelope.artifact.payload
        assert payload["interfaces_audited"] >= 2


def test_verify_phase(temp_target):
    phase = VerifyPhase()
    with tempfile.TemporaryDirectory() as out_dir:
        envelope = phase.run(temp_target, {}, out_dir)
        assert envelope.phase == PhaseName.VERIFY
        assert envelope.status in (VerificationStatus.PASS, VerificationStatus.WARN)
        payload = envelope.artifact.payload
        assert "benchmark" in payload
        assert payload["benchmark"]["meets_fast_feedback_sla"] is True


def test_codify_phase(temp_target):
    phase = CodifyPhase()
    with tempfile.TemporaryDirectory() as out_dir:
        ctx = {
            "deletion_candidates": [
                {
                    "target": "os_system_invocation",
                    "evidence_id": "evi-11112222",
                    "location": "temp_target.py:25",
                    "rationale": "Direct invocation of shell binary",
                    "action": "REPLACE",
                    "severity": "HIGH",
                }
            ],
        }
        envelope = phase.run(temp_target, ctx, out_dir)
        assert envelope.phase == PhaseName.CODIFY
        assert envelope.status == VerificationStatus.PASS
        payload = envelope.artifact.payload
        assert payload["candidates_count"] >= 1
        assert payload["admission_record"]["admission_status"] == "PENDING_REVIEW"


@pytest.mark.parametrize("name", ["notes.txt", "data.json"])
def test_verify_blocks_unsupported_sources(tmp_path, name):
    target = tmp_path / name
    target.write_text("{}", encoding="utf-8")
    envelope = VerifyPhase().run(str(target), {}, str(tmp_path))
    assert envelope.status == VerificationStatus.BLOCKED
    assert envelope.artifact.payload["total_files_audited"] == 0


def test_codify_does_not_invent_findings_on_its_own_code():
    from hardening_loop.phases import codify

    payload, _, status = CodifyPhase().execute(str(codify.__file__), {})
    assert status == VerificationStatus.PASS
    assert payload["candidates"] == []
    assert payload["admission_record"]["admission_status"] == "NONE"


def test_directory_inventory_reports_incomplete_traversal(tmp_path, monkeypatch):
    (tmp_path / "valid.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    unreadable = tmp_path / "sub"
    unreadable.mkdir()
    real_scandir = os.scandir

    def selective_scandir(path):
        if os.fspath(path) == str(unreadable):
            raise PermissionError(13, "Synthetic access failure", str(unreadable))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", selective_scandir)
    for phase in (QuestionPhase(), DeletePhase(), SimplifyPhase(), VerifyPhase()):
        payload, _, status = phase.execute(str(tmp_path), {})
        assert status == VerificationStatus.FAIL
        assert "Synthetic access failure" in payload["error"]


def test_directory_inventory_ignores_non_python_files(tmp_path):
    (tmp_path / "notes.txt").write_bytes(b"\xff")
    (tmp_path / "z.py").write_text("z: int = 2\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("a: int = 1\n", encoding="utf-8")
    from hardening_loop.phases.base import collect_sources

    sources, errors = collect_sources(str(tmp_path))
    assert errors == []
    assert [os.path.basename(path) for path in sources] == ["a.py", "z.py"]
