"""Knowledge Admission Gate — Governs transition from empirical findings to accepted rules."""

import json
import os
import tempfile
from typing import Any

import yaml

from .models import (
    AdmissionStatus,
    Finding,
    FindingCategory,
    FindingSeverity,
    KnowledgeCandidate,
    RuleProposal,
    utc_now_iso,
)
from .schema_validator import SchemaValidationError, SchemaValidator


class KnowledgeAdmissionError(RuntimeError):
    """Raised when an illegal knowledge promotion is attempted."""

    pass


def validate_candidate_batch(payload: Any) -> list[dict[str, Any]]:
    """Validate every item in a single candidate or a non-empty candidate batch."""
    items = payload if isinstance(payload, list) else [payload]
    if not items:
        raise SchemaValidationError("knowledge_candidate", ["Candidate batch must not be empty"])
    for index, item in enumerate(items, start=1):
        try:
            SchemaValidator.validate_or_raise("knowledge_candidate", item)
        except SchemaValidationError as exc:
            raise SchemaValidationError(
                "knowledge_candidate", [f"Candidate {index}: {message}" for message in exc.errors]
            ) from exc
    return items


def write_review_receipt(path: str, decision: dict[str, Any]) -> None:
    """Publish one complete receipt without replacing an earlier decision."""
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=os.path.dirname(path), prefix=".review-", delete=False
    ) as pending:
        temporary_path = pending.name
        try:
            json.dump(decision, pending, indent=2, sort_keys=True, ensure_ascii=False)
            pending.flush()
            os.fsync(pending.fileno())
            pending.close()
            # A same-directory hard link atomically publishes, failing if path already exists.
            os.link(temporary_path, path)
        finally:
            os.unlink(temporary_path)


class KnowledgeAdmissionGate:
    """Aduana de Conocimiento: enforces review before promoting findings to canonical rules."""

    @staticmethod
    def create_candidate(
        candidate_id: str,
        observation: str,
        category: FindingCategory,
        severity: FindingSeverity,
        finding_description: str,
        target_lines: list[int],
        rule_id: str,
        rule_title: str,
        enforcement_mechanism: str,
        rationale: str,
        evidence_references: list[str],
        suggested_fix: str | None = None,
        created_at: str | None = None,
    ) -> KnowledgeCandidate:
        finding = Finding(
            category=category,
            severity=severity,
            description=finding_description,
            target_lines=target_lines,
        )
        proposal = RuleProposal(
            rule_id=rule_id,
            title=rule_title,
            enforcement_mechanism=enforcement_mechanism,
            rationale=rationale,
            suggested_fix=suggested_fix,
        )
        candidate = KnowledgeCandidate(
            candidate_id=candidate_id,
            observation=observation,
            finding=finding,
            rule_proposal=proposal,
            evidence_references=evidence_references,
            admission_status=AdmissionStatus.PENDING_REVIEW,
            created_at=created_at or utc_now_iso(),
        )
        candidate.validate_schema()
        return candidate

    @staticmethod
    def review_candidate(
        candidate: KnowledgeCandidate,
        decision: AdmissionStatus,
        reviewer: str,
        notes: str = "",
    ) -> KnowledgeCandidate:
        if decision not in (AdmissionStatus.ACCEPTED, AdmissionStatus.REJECTED, AdmissionStatus.OBSOLETE):
            raise KnowledgeAdmissionError(
                f"Invalid review decision '{decision}'. Must be ACCEPTED, REJECTED, or OBSOLETE."
            )
        if not reviewer or not reviewer.strip():
            raise KnowledgeAdmissionError("Reviewer identity is mandatory for knowledge admission.")

        candidate.admission_status = decision
        candidate.reviewer = reviewer.strip()
        candidate.reviewed_at = utc_now_iso()
        candidate.review_notes = notes
        candidate.validate_schema()
        return candidate

    @staticmethod
    def export_candidate_yaml(candidate: KnowledgeCandidate) -> str:
        candidate.validate_schema()
        return yaml.dump(candidate.to_dict(), sort_keys=False, allow_unicode=True)

    @staticmethod
    def load_candidate_yaml(yaml_content: str) -> KnowledgeCandidate:
        return KnowledgeAdmissionGate.candidate_from_dict(yaml.safe_load(yaml_content))

    @staticmethod
    def candidate_from_dict(raw: dict[str, Any]) -> KnowledgeCandidate:
        f_raw = raw["finding"]
        r_raw = raw["rule_proposal"]
        finding = Finding(
            category=FindingCategory(f_raw["category"]),
            severity=FindingSeverity(f_raw["severity"]),
            description=f_raw["description"],
            target_lines=f_raw.get("target_lines", []),
        )
        rule_proposal = RuleProposal(
            rule_id=r_raw["rule_id"],
            title=r_raw["title"],
            enforcement_mechanism=r_raw["enforcement_mechanism"],
            rationale=r_raw["rationale"],
            suggested_fix=r_raw.get("suggested_fix"),
        )
        candidate = KnowledgeCandidate(
            candidate_id=raw["candidate_id"],
            observation=raw["observation"],
            finding=finding,
            rule_proposal=rule_proposal,
            evidence_references=raw.get("evidence_references", []),
            admission_status=AdmissionStatus(raw.get("admission_status", AdmissionStatus.PENDING_REVIEW.value)),
            reviewer=raw.get("reviewer"),
            reviewed_at=raw.get("reviewed_at"),
            review_notes=raw.get("review_notes"),
            created_at=raw.get("created_at") or utc_now_iso(),
        )
        candidate.validate_schema()
        return candidate
