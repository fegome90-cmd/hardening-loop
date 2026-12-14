"""Tests for CLI subcommands: `inspect`, `validate`, and workspace sandboxing."""

import io
import json
import os
import shutil
import tempfile
from contextlib import redirect_stdout
from hashlib import sha256
from pathlib import Path

import yaml

from hardening_loop.cli import main


def test_cli_inspect_valid_evidence_passes():
    """`hardening-loop inspect` over an untampered evidence dir returns exit code 0."""
    target = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fixtures", "qwen-tool-loop.py"))
    out_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "evidence", "tmp_inspect_valid"))
    os.makedirs(out_dir, exist_ok=True)
    try:
        # 1. Run pipeline
        main(["run", "--target", target, "--phase", "all", "--output", out_dir, "-q"])

        # 2. Inspect evidence directory
        f = io.StringIO()
        with redirect_stdout(f):
            exit_code = main(["inspect", out_dir, "--json"])
        assert exit_code == 0
        data = json.loads(f.getvalue().strip())
        assert data["integrity_status"] == "INTEGRITY_PASS"
        assert data["tamper_detected"] is False
        assert data["total_envelopes_verified"] == 5
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def test_cli_inspect_tampered_manifest_fails_closed_code_2():
    """`hardening-loop inspect` detects tampered manifest digest and returns exit code 2."""
    target = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fixtures", "qwen-tool-loop.py"))
    out_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "evidence", "tmp_inspect_tamper"))
    os.makedirs(out_dir, exist_ok=True)
    try:
        main(["run", "--target", target, "--phase", "all", "--output", out_dir, "-q"])
        manifest_path = os.path.join(out_dir, "evidence_manifest.json")

        # Tamper with the manifest payload
        with open(manifest_path) as f:
            data = json.loads(f.read())
        data["envelopes"][0]["canonical_evidence"]["artifact_payload"]["hacked"] = True
        with open(manifest_path, "w") as f:
            json.dump(data, f)

        # Inspect must fail closed
        exit_code = main(["inspect", out_dir])
        assert exit_code == 2
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def test_cli_validate_valid_candidate_passes():
    """`hardening-loop validate` on valid knowledge candidate returns 0."""
    target = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fixtures", "qwen-tool-loop.py"))
    out_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "evidence", "tmp_validate_cand"))
    os.makedirs(out_dir, exist_ok=True)
    try:
        main(["run", "--target", target, "--phase", "all", "--output", out_dir, "-q"])
        candidate_file = os.path.join(out_dir, "knowledge_candidate.yaml")

        exit_code = main(["validate", candidate_file, "--json"])
        assert exit_code == 0
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def test_cli_validate_corrupted_payload_fails_closed_code_2():
    """`hardening-loop validate` on invalid JSON schema payload returns code 2."""
    corrupted_file = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "evidence", "corrupted_env.json"))
    os.makedirs(os.path.dirname(corrupted_file), exist_ok=True)
    try:
        with open(corrupted_file, "w") as f:
            json.dump({"invalid_envelope": True}, f)

        exit_code = main(["validate", corrupted_file, "--schema", "evidence_envelope"])
        assert exit_code == 2
    finally:
        if os.path.exists(corrupted_file):
            os.remove(corrupted_file)


def test_cli_workspace_sandbox_traversal_fails_closed_code_2():
    """CLI commands with path traversal outside workspace_root fail closed with code 2."""
    with tempfile.TemporaryDirectory() as ws, tempfile.TemporaryDirectory() as outside:
        target_outside = os.path.join(outside, "target.py")
        with open(target_outside, "w") as f:
            f.write("# code")

        out_dir = os.path.join(ws, "evidence")
        exit_code = main(["run", "--target", target_outside, "--output", out_dir, "--workspace-root", ws])
        assert exit_code == 2


def test_isolated_phase_leaves_inspectable_terminal_manifest(tmp_path, capsys):
    for name, payload, status, exit_code in (
        ("valid", "def f():\n    return 1\n", "PASS", 0),
        ("invalid", "def (\n", "FAIL", 1),
    ):
        target = tmp_path / f"{name}.py"
        target.write_text(payload, encoding="utf-8")
        output = tmp_path / name
        root = ["--workspace-root", str(tmp_path)]
        assert (
            main(["run", "--target", str(target), "--output", str(output), "--phase", "verify", "--json", *root])
            == exit_code
        )
        envelope = json.loads(capsys.readouterr().out)
        manifest = json.loads((output / "evidence_manifest.json").read_text(encoding="utf-8"))
        assert manifest["envelopes"] == [envelope]
        assert manifest["final_status"] == status
        assert main(["inspect", str(output), "-q", *root]) == 0


def test_telemetry_requires_a_schema_valid_manifest(tmp_path, capsys):
    (tmp_path / "evidence_manifest.json").write_text("{}", encoding="utf-8")
    assert main(["telemetry", str(tmp_path), "--workspace-root", str(tmp_path), "--json"]) != 0
    assert not capsys.readouterr().out


def test_candidate_batches_validate_each_item_before_review(tmp_path):
    source = tmp_path / "fixture.py"
    source.write_text("p = '/Users/dev/sample_config'\n", encoding="utf-8")
    output = tmp_path / "evidence"
    root = ["--workspace-root", str(tmp_path)]
    assert main(["run", "--target", str(source), "--output", str(output), "-q", *root]) == 0
    candidate_path = output / "knowledge_candidate.yaml"
    valid = yaml.safe_load(candidate_path.read_text(encoding="utf-8"))[0]
    batch = tmp_path / "batch.yaml"
    batch.write_text(yaml.safe_dump([valid, {"note": "invalid test fixture"}]), encoding="utf-8")
    original = batch.read_bytes()
    for explicit in ([], ["--schema", "knowledge_candidate"]):
        assert main(["validate", str(batch), *explicit, "-q", *root]) == 2
    assert main(["review", str(batch), "--reject", "--reviewer", "Fixture", "-q", *root]) == 2
    assert batch.read_bytes() == original
    assert sorted(tmp_path.glob("batch*")) == [batch]
    batch.write_text(yaml.safe_dump([valid, {**valid, "candidate_id": "kc-001122334455"}]), encoding="utf-8")
    for explicit in ([], ["--schema", "knowledge_candidate"]):
        assert main(["validate", str(batch), *explicit, "-q", *root]) == 0
    batch.write_text("[]\n", encoding="utf-8")
    assert main(["validate", str(batch), "--schema", "knowledge_candidate", "-q", *root]) == 2
    assert main(["review", str(batch), "--reject", "--reviewer", "Fixture", "-q", *root]) == 2


def test_review_preserves_evidence_and_does_not_overwrite_decision(tmp_path, capsys, monkeypatch):
    source = tmp_path / "fixture.py"
    source.write_text("p = '/Users/dev/sample_config'\n", encoding="utf-8")
    output = tmp_path / "evidence"
    root = ["--workspace-root", str(tmp_path)]
    assert main(["run", "--target", str(source), "--output", str(output), "--json", *root]) == 0
    capsys.readouterr()
    candidate = output / "knowledge_candidate.yaml"
    original = candidate.read_bytes()

    def interrupted_publish(*_args):
        raise OSError("Synthetic failure before receipt publication")

    with monkeypatch.context() as fault:
        fault.setattr("hardening_loop.admission.os.link", interrupted_publish)
        assert main(["review", str(candidate), "--reject", "--reviewer", "Fixture", "-q", *root]) == 1
    assert candidate.read_bytes() == original
    assert not list(output.glob("*.review.json"))
    assert not list(output.glob(".review-*"))

    assert main(["review", str(candidate), "--reject", "--reviewer", "Fixture", "--json", *root]) == 0
    assert candidate.read_bytes() == original
    result = json.loads(capsys.readouterr().out)
    assert result["source_sha256"] == sha256(original).hexdigest()
    receipt = Path(result["decision_file"])
    decision_bytes = receipt.read_bytes()
    assert main(["inspect", str(output), "-q", *root]) == 0
    assert main(["review", str(candidate), "--admit", "--reviewer", "Fixture", "-q", *root]) != 0
    assert receipt.read_bytes() == decision_bytes
    assert candidate.read_bytes() == original


def test_codify_uses_the_origin_of_each_actual_observation(tmp_path, capsys):
    source = tmp_path / "fixture.py"
    source.write_text("p = '/Users/dev/sample_config'\n", encoding="utf-8")
    output = tmp_path / "evidence"
    root = ["--workspace-root", str(tmp_path)]
    assert main(["run", "--target", str(source), "--output", str(output), "--json", *root]) == 0
    envelopes = {
        env["canonical_evidence"]["phase"]: env["canonical_evidence"]
        for env in json.loads(capsys.readouterr().out)["envelopes"]
    }
    candidates = envelopes["codify"]["artifact_payload"]["candidates"]
    assert candidates
    requirement_candidates = [item for item in candidates if item["rule_proposal"]["rule_id"].startswith("RULE-REQ-")]
    assert requirement_candidates
    assert all(item["evidence_references"] == [envelopes["question"]["evidence_id"]] for item in requirement_candidates)
    assert all(item["admission_status"] == "PENDING_REVIEW" for item in candidates)
