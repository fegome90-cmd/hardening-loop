"""Integration test: End-to-end Hardening Loop execution on baseline qwen-tool-loop target."""

import json
import os

from hardening_loop.models import HardeningState, PhaseName, VerificationStatus
from hardening_loop.runner import HardeningRunner


def test_qwen_tool_loop_full_hardening_cycle(tmp_path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    fixture_src = os.path.join(os.path.dirname(__file__), "..", "fixtures", "qwen-tool-loop.py")
    target_path = ws / "qwen-tool-loop.py"
    with open(fixture_src, encoding="utf-8") as f_in, open(target_path, "w", encoding="utf-8") as f_out:
        f_out.write(f_in.read())

    out_dir = str(ws / "evidence")
    runner = HardeningRunner(target_path=str(target_path), output_dir=out_dir, workspace_root=str(ws))
    envelopes = runner.run_all()

    assert len(envelopes) == 5
    assert runner.work_unit.state == HardeningState.KNOWLEDGE_CANDIDATE
    assert runner.work_unit.phases_executed == ["question", "delete", "simplify", "verify", "codify"]

    # 1. Verify QUESTION phase findings
    req_file = os.path.join(out_dir, "requirements_audit.json")
    assert os.path.exists(req_file)
    with open(req_file) as f:
        req_data = json.load(f)
    assert req_data["total_requirements_audited"] >= 1

    # 2. Verify DELETE phase findings
    del_file = os.path.join(out_dir, "deletion_candidates.json")
    patch_file = os.path.join(out_dir, "diff.patch")
    assert os.path.exists(del_file)
    assert os.path.exists(patch_file)
    with open(del_file) as f:
        del_candidates = json.load(f)
    assert len(del_candidates) >= 1
    candidate_targets = [c["target"] for c in del_candidates]
    assert "unconstrained_shell_harness" in candidate_targets

    # 3. Verify SIMPLIFY phase
    contract_file = os.path.join(out_dir, "contract_diff.json")
    assert os.path.exists(contract_file)
    with open(contract_file) as f:
        contract_data = json.load(f)
    simplify = next(envelope for envelope in envelopes if envelope.phase is PhaseName.SIMPLIFY)
    serialized = json.loads(json.dumps(simplify.to_dict()))
    assert contract_data == serialized["canonical_evidence"]["artifact_payload"]
    assert simplify.status is VerificationStatus.PASS
    assert contract_data["interfaces_audited"] >= 1
    assert contract_data["contract_analysis"]
    assert contract_data["interface_breaking_changes_detected"] is None
    assert all(item["breaking_change"] is None for item in contract_data["contract_analysis"])
    assert "compatibility not verified" in contract_data["simplification_summary"].lower()
    assert any("compatibility not verified" in check.lower() for check in simplify.runtime.checks)

    # 4. Verify VERIFY phase
    test_res_file = os.path.join(out_dir, "test_results.json")
    benchmark_file = os.path.join(out_dir, "benchmark.json")
    assert os.path.exists(test_res_file)
    assert os.path.exists(benchmark_file)
    with open(benchmark_file) as f:
        bench_data = json.load(f)
    assert bench_data["meets_fast_feedback_sla"] is True

    # 5. Verify CODIFY phase & Admission Gate
    kc_file = os.path.join(out_dir, "knowledge_candidate.yaml")
    admission_file = os.path.join(out_dir, "admission_record.json")
    assert os.path.exists(kc_file)
    assert os.path.exists(admission_file)
    with open(admission_file) as f:
        adm_data = json.load(f)
    assert adm_data["admission_status"] == "PENDING_REVIEW"
    assert adm_data["gate_policy"] == "NO_AUTO_CANONICAL"

    # 6. Verify Manifest and WorkUnit records
    manifest_file = os.path.join(out_dir, "evidence_manifest.json")
    wu_file = os.path.join(out_dir, "work_unit.json")
    assert os.path.exists(manifest_file)
    assert os.path.exists(wu_file)


def test_simplify_without_signatures_still_has_no_compatibility_verdict(tmp_path):
    target = tmp_path / "constants.py"
    target.write_text("SETTINGS = 1\n", encoding="utf-8")
    out_dir = tmp_path / "evidence"
    runner = HardeningRunner(target_path=str(target), output_dir=str(out_dir), workspace_root=str(tmp_path))

    envelopes = runner.run_all()
    assert any(envelope.phase is PhaseName.VERIFY for envelope in envelopes)
    contract = json.loads((out_dir / "contract_diff.json").read_text(encoding="utf-8"))
    assert contract["total_files_audited"] == 1
    assert contract["interfaces_audited"] == 0
    assert contract["contract_analysis"] == []
    assert contract["interface_breaking_changes_detected"] is None


def test_clean_cycle_stays_verified_when_codify_has_no_candidates(tmp_path):
    target = tmp_path / "clean.py"
    target.write_text("def f() -> int:\n    return 1\n", encoding="utf-8")
    runner = HardeningRunner(str(target), str(tmp_path / "evidence"), str(tmp_path))
    envelopes = runner.run_all()
    assert [envelope.status for envelope in envelopes] == [VerificationStatus.PASS] * 5
    assert envelopes[-1].artifact.payload["admission_record"]["admission_status"] == "NONE"
    assert runner.work_unit.state == HardeningState.VERIFIED


def test_runner_codify_does_not_treat_caller_input_as_upstream_observation(tmp_path):
    target = tmp_path / "clean.py"
    target.write_text("def f() -> int:\n    return 1\n", encoding="utf-8")
    runner = HardeningRunner(str(target), str(tmp_path / "evidence"), str(tmp_path))
    envelope = runner.run_phase(
        PhaseName.CODIFY,
        {"challenged_requirements": [{"id": "EXAMPLE", "statement": "synthetic", "evidence_id": "evi-1234567890ab"}]},
    )
    assert envelope.status == VerificationStatus.PASS
    assert envelope.artifact.payload["candidates"] == []
    runner.emitter.close()
