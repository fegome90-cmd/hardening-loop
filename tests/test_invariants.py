"""Ontological invariant and hermetic reproducibility tests for the Hardening Loop."""

import json
import os
import tempfile

import pytest

from hardening_loop.cli import main
from hardening_loop.models import (
    HardeningState,
    PhaseName,
    VerificationStatus,
    compute_canonical_directory_digest,
)
from hardening_loop.runner import HardeningRunner
from hardening_loop.states import InvalidStateTransitionError, StateMachine


def test_directory_target_canonical_digest():
    with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
        # Create identical files in d1 and d2
        f1_path = os.path.join(d1, "mod.py")
        f2_path = os.path.join(d2, "mod.py")
        with open(f1_path, "w") as f:
            f.write("def foo(): return 42\n")
        with open(f2_path, "w") as f:
            f.write("def foo(): return 42\n")

        hash1 = compute_canonical_directory_digest(d1)
        hash2 = compute_canonical_directory_digest(d2)
        assert hash1 == hash2
        assert len(hash1) == 64

        # Mutate d2
        with open(f2_path, "a") as f:
            f.write("# mutation\n")
        hash2_mutated = compute_canonical_directory_digest(d2)
        assert hash1 != hash2_mutated


def test_hermetic_reproducibility_run_a_vs_run_b(tmp_path):
    """Invariant: Two independent runs over the same codebase produce identical canonical evidence hashes."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    target_dir = ws / "pkg"
    target_dir.mkdir()
    (target_dir / "__init__.py").write_text("# init\n", encoding="utf-8")
    (target_dir / "mod.py").write_text("def foo(): return 42\n", encoding="utf-8")

    out_a = str(ws / "out_a")
    out_b = str(ws / "out_b")

    runner_a = HardeningRunner(target_path=str(target_dir), output_dir=out_a, workspace_root=str(ws))
    envelopes_a = runner_a.run_all()

    runner_b = HardeningRunner(target_path=str(target_dir), output_dir=out_b, workspace_root=str(ws))
    envelopes_b = runner_b.run_all()

    assert len(envelopes_a) == len(envelopes_b) == 5

    # Output payload hashes and canonical digests must match bit-for-bit across all 5 phases
    for env_a, env_b in zip(envelopes_a, envelopes_b, strict=True):
        assert env_a.phase == env_b.phase
        assert env_a.output_hash == env_b.output_hash, f"Hash mismatch in phase {env_a.phase}"
        assert env_a.input_hash == env_b.input_hash
        assert env_a.method_version == env_b.method_version
        assert env_a.execution_context_hash == env_b.execution_context_hash
        assert env_a.canonical.canonical_hash() == env_b.canonical.canonical_hash()


def test_admission_gate_bypass_prevention(tmp_path):
    """Invariant: A WorkUnit can never transition to ADMITTED or CANONICAL skipping review."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    target_file = ws / "target.py"
    target_file.write_text("def target(): pass\n", encoding="utf-8")

    runner = HardeningRunner(target_path=str(target_file), output_dir=str(ws / "dummy"), workspace_root=str(ws))

    assert runner.work_unit.state == HardeningState.DRAFT

    # Attempt direct skip to ADMITTED
    with pytest.raises(InvalidStateTransitionError):
        StateMachine.transition(runner.work_unit, HardeningState.ADMITTED)

    # Attempt direct skip to CANONICAL
    with pytest.raises(InvalidStateTransitionError):
        StateMachine.transition(runner.work_unit, HardeningState.CANONICAL)


def test_envelope_provenance_schema_fields(tmp_path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    target_file = ws / "target.py"
    target_file.write_text("def target(): pass\n", encoding="utf-8")

    runner = HardeningRunner(target_path=str(target_file), output_dir=str(ws / "out"), workspace_root=str(ws))
    envelopes = runner.run_all()
    for env in envelopes:
        d = env.to_dict()
        assert "canonical_evidence" in d
        assert "runtime_receipt" in d
        c = d["canonical_evidence"]
        assert "method_version" in c
        assert "execution_context_hash" in c
        assert len(c["execution_context_hash"]) == 64
        assert c["method_version"] == "v0.3"


@pytest.mark.parametrize("phase", ["verify", "all"])
def test_cli_blocks_verify_without_python(tmp_path, capsys, phase):
    if phase == "verify":
        target = tmp_path / "data.json"
        target.write_text("{}", encoding="utf-8")
    else:
        target = tmp_path / "target"
        target.mkdir()
        (target / "notes.txt").write_text("{}", encoding="utf-8")
    code = main(
        [
            "run",
            "--target",
            str(target),
            "--phase",
            phase,
            "--workspace-root",
            str(tmp_path),
            "--output",
            str(tmp_path / "evidence"),
            "--json",
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    if phase == "all":
        assert payload["final_status"] == "FAIL"
        assert [e["canonical_evidence"]["phase"] for e in payload["envelopes"]] == [
            "question",
            "delete",
            "simplify",
            "verify",
        ]
        assert not (tmp_path / "evidence" / "knowledge_candidate.yaml").exists()
        payload = payload["envelopes"][-1]
    assert payload["runtime_receipt"]["status"] == "BLOCKED"
    assert payload["canonical_evidence"]["artifact_payload"]["total_files_audited"] == 0


@pytest.mark.parametrize("status", [VerificationStatus.FAIL, VerificationStatus.BLOCKED])
@pytest.mark.parametrize(
    ("phase", "state"),
    [
        (PhaseName.SIMPLIFY, HardeningState.AUDITING),
        (PhaseName.VERIFY, HardeningState.PATCH_PROPOSED),
        (PhaseName.CODIFY, HardeningState.VERIFIED),
    ],
)
def test_failed_phase_preserves_last_state(tmp_path, monkeypatch, phase, state, status):
    target = tmp_path / "target.py"
    target.write_text("def sample(): return 1\n", encoding="utf-8")
    runner = HardeningRunner(str(target), str(tmp_path / "evidence"), str(tmp_path))

    def stub_phase(target_path, context):
        return {}, ["Synthetic phase result"], status

    monkeypatch.setattr(runner.phases[phase], "execute", stub_phase)
    envelopes = runner.run_all()
    assert envelopes[-1].phase == phase
    assert envelopes[-1].status == status
    assert runner.work_unit.state == state
    if phase == PhaseName.CODIFY:
        assert (tmp_path / "evidence" / "knowledge_candidate.yaml").read_text(encoding="utf-8").strip() == "[]"
    else:
        assert not (tmp_path / "evidence" / "knowledge_candidate.yaml").exists()
