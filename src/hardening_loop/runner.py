"""Hardening Loop Execution Runner — Minimal orchestration of the 5-phase algorithmic loop."""

from __future__ import annotations

import json
import logging
import os
import subprocess
from typing import Any

import yaml

from .models import (
    OWNED_RUN_ARTIFACTS,
    EvidenceEnvelope,
    HardeningState,
    PhaseName,
    VerificationStatus,
    WorkUnit,
    compute_canonical_directory_digest,
    compute_execution_context_hash,
    sha256_dict,
    sha256_text,
    utc_now_iso,
)
from .phases.base import BasePhase
from .phases.codify import CodifyPhase
from .phases.delete import DeletePhase
from .phases.question import QuestionPhase
from .phases.simplify import SimplifyPhase
from .phases.verify import VerifyPhase
from .sandbox import assert_within_workspace
from .states import StateMachine
from .telemetry import TelemetryCollector, TelemetryEmitter


def aggregate_final_status(envelopes: list[EvidenceEnvelope]) -> str:
    """Monotonically aggregates envelope statuses under strict fail-closed precedence.

    Hierarchy: FAIL / BLOCKED / ERROR > WARN > PASS.
    A single FAIL turns the entire run to FAIL.
    """
    if not envelopes:
        return "FAIL"

    statuses = [e.status for e in envelopes]
    if any(s in (VerificationStatus.FAIL, VerificationStatus.BLOCKED) for s in statuses):
        return "FAIL"
    if any(s == VerificationStatus.WARN for s in statuses):
        return "WARN"
    return "PASS"


def count_target_loc(target_path: str) -> int:
    """Recursively calculates total lines of code across target file(s) with deterministic traversal."""
    if not os.path.exists(target_path):
        raise ValueError(f"Target path does not exist: {target_path}")
    if os.path.isfile(target_path):
        with open(target_path, encoding="utf-8") as f:
            return len(f.readlines())

    total = 0
    for root, dirs, files in os.walk(target_path):
        dirs.sort()
        for file in sorted(files):
            if file.endswith(".py"):
                full_p = os.path.join(root, file)
                with open(full_p, encoding="utf-8") as f:
                    total += len(f.readlines())
    return total


class HardeningRunner:
    """Coordinates execution of the Algorithmic Code Hardening Loop."""

    def __init__(self, target_path: str, output_dir: str, workspace_root: str | None = None):
        self.workspace_root = os.path.realpath(workspace_root or os.getcwd())
        self.target_path = os.path.realpath(os.path.abspath(target_path))
        self.output_dir = os.path.realpath(os.path.abspath(output_dir))
        assert_within_workspace(self.target_path, self.workspace_root)
        assert_within_workspace(self.output_dir, self.workspace_root)
        os.makedirs(self.output_dir, exist_ok=True)

        for art_name in OWNED_RUN_ARTIFACTS:
            art_path = os.path.join(self.output_dir, art_name)
            if os.path.exists(art_path):
                raise ValueError(
                    f"Output directory '{self.output_dir}' already contains evidence ({art_name}) from a prior run. "
                    "Specify a clean output directory to prevent mixing or destroying evidence."
                )

        target_hash = compute_canonical_directory_digest(self.target_path)
        run_id = f"wu-{target_hash[:12] if target_hash else '000000000000'}"
        trace_id = f"tr_{run_id}"

        self.work_unit = WorkUnit(
            work_unit_id=run_id,
            target_path=self.target_path,
            target_hash=target_hash,
            state=HardeningState.DRAFT,
            metadata={
                "runner_version": "0.3.0",
                "method_version": "v0.3",
                "execution_context_hash": compute_execution_context_hash(),
            },
        )
        self.envelopes: list[EvidenceEnvelope] = []
        self.telemetry = TelemetryCollector()
        self.emitter = TelemetryEmitter(
            output_dir=self.output_dir,
            run_id=run_id,
            trace_id=trace_id,
            workspace_root=self.workspace_root,
        )
        self._emitter_run_started = False

        # Cache git context once per runner instance for stable provenance snapshot
        self._cached_git_context = self._git_context()

        # Instantiate fresh, unshared phase instances per runner
        self.phases: dict[PhaseName, BasePhase] = {
            PhaseName.QUESTION: QuestionPhase(),
            PhaseName.DELETE: DeletePhase(),
            PhaseName.SIMPLIFY: SimplifyPhase(),
            PhaseName.VERIFY: VerifyPhase(),
            PhaseName.CODIFY: CodifyPhase(),
        }

    def _git_context(self) -> dict[str, Any]:
        repo_dir = self.target_path if os.path.isdir(self.target_path) else os.path.dirname(self.target_path) or "."

        def _git(*args: str) -> str | None:
            try:
                result = subprocess.run(["git", *args], cwd=repo_dir, capture_output=True, text=True, timeout=10)
            except (OSError, subprocess.SubprocessError):
                return None
            if result.returncode != 0:
                return None
            return result.stdout.strip() or None

        sha = _git("rev-parse", "HEAD")
        branch = _git("rev-parse", "--abbrev-ref", "HEAD")
        porcelain = _git("status", "--porcelain")
        if sha and len(sha) == 40 and branch:
            return {
                "git_sha": sha,
                "branch": branch,
                "dirty_worktree": bool(porcelain),
                "git_available": True,
            }
        return {
            "git_sha": "0" * 40,
            "branch": "UNKNOWN",
            "dirty_worktree": False,
            "git_available": False,
        }

    def _ensure_run_started(self) -> None:
        if not self._emitter_run_started:
            git_ctx = self._cached_git_context
            input_h = self.work_unit.target_hash if self.work_unit.target_hash else sha256_text("")
            self.emitter.start_run(
                git_sha=git_ctx["git_sha"],
                branch=git_ctx["branch"],
                dirty_worktree=git_ctx["dirty_worktree"],
                git_available=git_ctx.get("git_available", False),
                runner_version=str(self.work_unit.metadata.get("runner_version", "0.3.0")),
                config_hash=str(self.work_unit.metadata.get("execution_context_hash", sha256_text("cfg"))),
                input_hash=input_h,
            )
            self._emitter_run_started = True

    def _codify_context(self) -> dict[str, list[dict[str, Any]]]:
        """Derive observation inputs from this run, not from caller assertions."""
        deletion_candidates: list[dict[str, Any]] = []
        challenged_requirements: list[dict[str, Any]] = []
        verify_failures: list[dict[str, Any]] = []
        for env in self.envelopes:
            if env.status not in (VerificationStatus.PASS, VerificationStatus.WARN):
                continue
            payload = env.canonical.artifact_payload
            if env.phase == PhaseName.DELETE:
                deletion_candidates.extend(
                    {**item, "evidence_id": env.evidence_id} for item in payload.get("deletion_candidates", [])
                )
            elif env.phase == PhaseName.QUESTION:
                for req in payload.get("requirements", []):
                    if not req.get("justification_valid", True):
                        challenged_requirements.append({**req, "evidence_id": env.evidence_id})
            elif env.phase == PhaseName.VERIFY:
                for chk in payload.get("test_results", {}).get("checks", []):
                    if not chk.get("passed", True):
                        verify_failures.append({**chk, "evidence_id": env.evidence_id})

        return {
            "deletion_candidates": deletion_candidates,
            "challenged_requirements": challenged_requirements,
            "verify_failures": verify_failures,
        }

    def run_phase(self, phase_name: PhaseName, context: dict[str, Any] | None = None) -> EvidenceEnvelope:
        phase = self.phases.get(phase_name)
        if not phase:
            raise ValueError(f"Unknown phase '{phase_name}'")

        self._ensure_run_started()

        if self.work_unit.state == HardeningState.DRAFT:
            StateMachine.transition(self.work_unit, HardeningState.AUDITING, reason="Starting hardening run")

        self.telemetry.start_phase(phase_name.value)
        self.emitter.start_phase(phase_name.value)

        ctx = context.copy() if context else {}

        if phase_name == PhaseName.CODIFY:
            ctx.update(self._codify_context())

        envelope = phase.run(self.target_path, ctx, self.output_dir)
        self.envelopes.append(envelope)
        self.work_unit.phases_executed.append(phase_name.value)

        # Extract telemetry metrics from payload
        payload = envelope.canonical.artifact_payload
        loc_count = payload.get("total_lines_of_code")
        if loc_count is None:
            loc_count = count_target_loc(self.target_path)
        ast_nodes = payload.get("total_ast_nodes_visited", 0)

        self.telemetry.record_phase_metrics(phase_name.value, loc=loc_count, ast_nodes=ast_nodes)
        duration_ms = self.telemetry.end_phase(phase_name.value)

        # Complete phase in WAL emitter
        phase_status = envelope.status.value
        if envelope.status in (VerificationStatus.FAIL, VerificationStatus.BLOCKED):
            self.emitter.fail_phase(phase_name.value, status=phase_status, duration_ms=duration_ms)
        else:
            self.emitter.complete_phase(phase_name.value, status=phase_status, duration_ms=duration_ms)

        # Write phase-specific canonical artifacts to output directory and register in emitter
        self._write_phase_artifacts(phase_name, envelope)

        # Failed phases keep their evidence but cannot advance the work unit.
        if envelope.status in (VerificationStatus.FAIL, VerificationStatus.BLOCKED):
            return envelope

        # Handle state progression
        if phase_name == PhaseName.SIMPLIFY:
            if self.work_unit.state == HardeningState.AUDITING:
                StateMachine.transition(
                    self.work_unit, HardeningState.PATCH_PROPOSED, reason="Audit and simplification complete"
                )
        elif phase_name == PhaseName.VERIFY:
            if self.work_unit.state == HardeningState.PATCH_PROPOSED:
                StateMachine.transition(
                    self.work_unit,
                    HardeningState.VERIFIED,
                    reason="Verification passed"
                    if envelope.status == VerificationStatus.PASS
                    else "Verification passed with warnings",
                )
        elif phase_name == PhaseName.CODIFY and payload.get("candidates"):
            if self.work_unit.state == HardeningState.VERIFIED:
                StateMachine.transition(
                    self.work_unit, HardeningState.KNOWLEDGE_CANDIDATE, reason="Knowledge candidates formulated"
                )

        return envelope

    def _write_phase_artifacts(self, phase_name: PhaseName, envelope: EvidenceEnvelope) -> None:
        payload = envelope.canonical.artifact_payload
        if phase_name == PhaseName.QUESTION:
            p = os.path.join(self.output_dir, "requirements_audit.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, sort_keys=True)
            self.emitter.write_artifact(p, artifact_type="evidence")
        elif phase_name == PhaseName.DELETE:
            p1 = os.path.join(self.output_dir, "deletion_candidates.json")
            with open(p1, "w", encoding="utf-8") as f:
                json.dump(payload.get("deletion_candidates", []), f, indent=2, sort_keys=True)
            self.emitter.write_artifact(p1, artifact_type="evidence")

            p2 = os.path.join(self.output_dir, "diff.patch")
            with open(p2, "w", encoding="utf-8") as f:
                f.write(payload.get("diff_patch", ""))
            self.emitter.write_artifact(p2, artifact_type="patch")

            p3 = os.path.join(self.output_dir, "rollback_reference.json")
            with open(p3, "w", encoding="utf-8") as f:
                json.dump(payload.get("rollback_reference", {}), f, indent=2, sort_keys=True)
            self.emitter.write_artifact(p3, artifact_type="evidence")
        elif phase_name == PhaseName.SIMPLIFY:
            p = os.path.join(self.output_dir, "contract_diff.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, sort_keys=True)
            self.emitter.write_artifact(p, artifact_type="evidence")
        elif phase_name == PhaseName.VERIFY:
            p1 = os.path.join(self.output_dir, "test_results.json")
            with open(p1, "w", encoding="utf-8") as f:
                json.dump(payload.get("test_results", {}), f, indent=2, sort_keys=True)
            self.emitter.write_artifact(p1, artifact_type="evidence")

            p2 = os.path.join(self.output_dir, "benchmark.json")
            with open(p2, "w", encoding="utf-8") as f:
                json.dump(payload.get("benchmark", {}), f, indent=2, sort_keys=True)
            self.emitter.write_artifact(p2, artifact_type="evidence")

            p3 = os.path.join(self.output_dir, "runtime_evidence.json")
            with open(p3, "w", encoding="utf-8") as f:
                json.dump(payload.get("runtime_evidence", {}), f, indent=2, sort_keys=True)
            self.emitter.write_artifact(p3, artifact_type="evidence")
        elif phase_name == PhaseName.CODIFY:
            # Materialize full candidate documents with real UTC creation timestamp for persistence
            raw_candidates = payload.get("candidates", [])
            materialized = []
            for c in raw_candidates:
                c_data = dict(c)
                if "created_at" not in c_data:
                    c_data["created_at"] = utc_now_iso()
                if "reviewer" not in c_data:
                    c_data["reviewer"] = None
                if "reviewed_at" not in c_data:
                    c_data["reviewed_at"] = None
                if "review_notes" not in c_data:
                    c_data["review_notes"] = None
                materialized.append(c_data)

            p1 = os.path.join(self.output_dir, "knowledge_candidate.yaml")
            with open(p1, "w", encoding="utf-8") as f:
                yaml.dump(materialized, f, sort_keys=True, allow_unicode=True)
            self.emitter.write_artifact(p1, artifact_type="evidence")

            p2 = os.path.join(self.output_dir, "admission_record.json")
            with open(p2, "w", encoding="utf-8") as f:
                json.dump(payload.get("admission_record", {}), f, indent=2, sort_keys=True)
            self.emitter.write_artifact(p2, artifact_type="evidence")

    def run_all(self) -> list[EvidenceEnvelope]:
        """Execute the five phases, stopping at the first failed or blocked phase."""
        return self._run(
            (
                PhaseName.QUESTION,
                PhaseName.DELETE,
                PhaseName.SIMPLIFY,
                PhaseName.VERIFY,
                PhaseName.CODIFY,
            )
        )

    def run_isolated(self, phase: PhaseName) -> EvidenceEnvelope:
        """Execute one phase with the same terminal evidence as a full run."""
        return self._run((phase,))[0]

    def _run(self, phases: tuple[PhaseName, ...]) -> list[EvidenceEnvelope]:
        git_ctx = self._cached_git_context
        failure_attempted = False
        failure_in_flight = False

        def record_failure(**fields: Any) -> None:
            nonlocal failure_attempted
            if failure_attempted:
                return
            # An interrupted WAL append may already have reached the file.
            failure_attempted = True
            self.emitter.fail_run(
                status="FAIL",
                git_sha=git_ctx["git_sha"],
                branch=git_ctx["branch"],
                dirty_worktree=git_ctx["dirty_worktree"],
                git_available=git_ctx.get("git_available", False),
                runner_version=str(self.work_unit.metadata.get("runner_version", "0.3.0")),
                config_hash=str(self.work_unit.metadata.get("execution_context_hash", sha256_text("cfg"))),
                input_hash=self.work_unit.target_hash or sha256_text(""),
                **fields,
            )

        try:
            self._ensure_run_started()

            for phase in phases:
                env = self.run_phase(phase)
                # Fail-closed (Ley VIII): abort immediately on critical/high verification failure
                if env.status in (VerificationStatus.FAIL, VerificationStatus.BLOCKED):
                    break

            final_status = aggregate_final_status(self.envelopes)

            if final_status == "FAIL":
                record_failure()

            # The published manifest, not a pre-write WAL event, confirms success.
            self._write_manifest(final_status)
            return self.envelopes
        except BaseException as exc:
            failure_in_flight = True
            if not isinstance(exc, Exception):
                raise
            # Fail-closed terminal manifest and WAL event emission on unexpected exception
            try:
                record_failure(reason_class=exc.__class__.__name__)
                self._write_manifest("FAIL")
            except Exception as term_exc:
                raise RuntimeError(
                    f"Execution failed with {exc} and terminal evidence persistence failed with {term_exc}"
                ) from exc
            raise
        finally:
            try:
                self.emitter.close()
            except Exception as close_exc:
                if not failure_in_flight:
                    raise
                logging.getLogger(__name__).warning("WAL close also failed: %s", close_exc)

    def _write_manifest(self, final_status: str) -> dict[str, Any]:
        """Writes the canonical manifest with epistemic blocks, artifact hashes, and telemetry."""
        canonical_blocks = [e.canonical.to_dict() for e in self.envelopes]
        canonical_manifest_digest = sha256_dict({"phases": canonical_blocks})

        telemetry_summary = self.telemetry.get_summary()
        telemetry_summary["final_status"] = final_status

        # Write work unit state and register artifact
        wu_path = os.path.join(self.output_dir, "work_unit.json")
        with open(wu_path, "w", encoding="utf-8") as f:
            json.dump(self.work_unit.to_dict(), f, indent=2, sort_keys=True)
        self.emitter.write_artifact(wu_path, artifact_type="work_unit")

        git_ctx = self._cached_git_context

        # Emit single unified manifest covering all fields in manifest_hash and schema validation
        manifest = self.emitter.write_manifest(
            final_status=final_status,
            git_sha=git_ctx["git_sha"],
            branch=git_ctx["branch"],
            dirty_worktree=git_ctx["dirty_worktree"],
            git_available=git_ctx.get("git_available", False),
            canonical_manifest_digest=canonical_manifest_digest,
            work_unit=self.work_unit.to_dict(),
            envelopes=[e.to_dict() for e in self.envelopes],
            runtime_telemetry=telemetry_summary,
        )
        return manifest
