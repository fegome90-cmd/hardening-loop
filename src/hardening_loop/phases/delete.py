"""Phase 2: DELETE HARNESS — Identify unnecessary complexity and dead harnesses with exact attribution."""

import ast
import os
import re
from typing import Any

from ..models import PhaseName, VerificationStatus, compute_target_hash
from .base import BasePhase, collect_sources, find_subprocess_calls, is_internal_framework_target


class DeletePhase(BasePhase):
    """Pinpoints unnecessary harnesses, dead branches, and unsafe capabilities with exact attribution."""

    def __init__(self):
        super().__init__(name=PhaseName.DELETE)

    def execute(
        self, target_path: str, context: dict[str, Any]
    ) -> tuple[dict[str, Any], list[str], VerificationStatus]:
        checks = []
        if not os.path.exists(target_path):
            return {"error": f"Target {target_path} not found"}, ["Target missing"], VerificationStatus.FAIL

        sources, read_errors = collect_sources(target_path)
        if read_errors:
            return (
                {"error": f"Failed to read sources: {'; '.join(read_errors)}"},
                ["Source reading error (fail-closed)"],
                VerificationStatus.FAIL,
            )

        deletion_candidates: list[dict[str, Any]] = []
        total_ast_nodes = 0
        checks.append(f"Scanned {len(sources)} source file(s) for deletion candidates and over-privileged harnesses")

        is_framework = is_internal_framework_target(target_path)

        for path, code in sources.items():
            fname = os.path.basename(path)
            try:
                tree = ast.parse(code, filename=path)
                total_ast_nodes += len(list(ast.walk(tree)))
            except SyntaxError as e:
                return (
                    {"error": f"Syntax error in {path}:{e.lineno}: {e.msg}"},
                    [f"AST parse failed in {fname}"],
                    VerificationStatus.FAIL,
                )

            # 1. Inspect subprocess calls across all import aliases
            subp_calls = find_subprocess_calls(tree)
            for node, has_shell_true in subp_calls:
                is_shell_binary = False
                if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
                    for elt in node.args[0].elts:
                        if isinstance(elt, ast.Constant) and str(elt.value) in (
                            "/bin/zsh",
                            "/bin/bash",
                            "bash",
                            "zsh",
                        ):
                            is_shell_binary = True

                if has_shell_true or is_shell_binary:
                    deletion_candidates.append(
                        {
                            "candidate_id": f"DEL-{len(deletion_candidates) + 1:03d}",
                            "target": "unconstrained_shell_harness",
                            "location": f"{fname}:{node.lineno}",
                            "rationale": "Direct invocation of shell binary or shell=True allows unconstrained command injection.",
                            "action": "REPLACE_WITH_STRUCTURED_RUNNER",
                            "severity": "HIGH",
                        }
                    )

            for n in ast.walk(tree):
                if isinstance(n, ast.Call):
                    # 2. os.system call
                    if (
                        isinstance(n.func, ast.Attribute)
                        and n.func.attr == "system"
                        and isinstance(n.func.value, ast.Name)
                        and n.func.value.id == "os"
                    ):
                        deletion_candidates.append(
                            {
                                "candidate_id": f"DEL-{len(deletion_candidates) + 1:03d}",
                                "target": "os_system_invocation",
                                "location": f"{fname}:{n.lineno}",
                                "rationale": "Direct invocation of os.system executes unconstrained shell commands.",
                                "action": "REPLACE_WITH_STRUCTURED_SUBPROCESS",
                                "severity": "HIGH",
                            }
                        )

                    # 3. Dynamic eval / exec
                    elif isinstance(n.func, ast.Name) and n.func.id in ("eval", "exec"):
                        deletion_candidates.append(
                            {
                                "candidate_id": f"DEL-{len(deletion_candidates) + 1:03d}",
                                "target": f"dynamic_{n.func.id}_call",
                                "location": f"{fname}:{n.lineno}",
                                "rationale": f"Dynamic execution via {n.func.id}() bypasses static analysis and introduces vulnerabilities.",
                                "action": "DELETE_OR_REFACTOR_STATICALLY",
                                "severity": "CRITICAL",
                            }
                        )

                # 4. Auto-promotion bypass functions (strictly for framework internal targets)
                elif is_framework and isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if n.name in ("auto_promote", "skip_review", "bypass_gate"):
                        deletion_candidates.append(
                            {
                                "candidate_id": f"DEL-{len(deletion_candidates) + 1:03d}",
                                "target": f"bypass_method_{n.name}",
                                "location": f"{fname}:{n.lineno}",
                                "rationale": "Knowledge Admission Gate prohibits auto-promotion to canonical without reviewer identity.",
                                "action": "DELETE_BYPASS_METHOD",
                                "severity": "CRITICAL",
                            }
                        )

            # 5. Check for hardcoded workspace/developer paths
            for lineno, line in enumerate(code.splitlines(), start=1):
                if re.search(r'["\']/(?:Users|home)/', line):
                    deletion_candidates.append(
                        {
                            "candidate_id": f"DEL-{len(deletion_candidates) + 1:03d}",
                            "target": "hardcoded_path_string",
                            "location": f"{fname}:{lineno}",
                            "rationale": "Hardcoded developer absolute path makes script brittle and non-relocatable.",
                            "action": "DELETE_AND_PARAMETERIZE",
                            "severity": "MEDIUM",
                        }
                    )

        payload = {
            "target": target_path,
            "total_files_scanned": len(sources),
            "total_ast_nodes_visited": total_ast_nodes,
            "deletion_candidates": deletion_candidates,
            "deletion_candidates_count": len(deletion_candidates),
            "diff_patch": "",  # Compatibility placeholder; this phase only reports findings.
            "rollback_reference": {
                "original_target_hash": compute_target_hash(target_path),
                "target_path": target_path,
            },
        }

        checks.append(f"Identified {len(deletion_candidates)} deletion candidates with exact location attribution")
        checks.append("No patch or rollback was executed")
        checks.append(
            "The empty patch is a compatibility placeholder; the rollback reference identifies the input only"
        )
        status = VerificationStatus.PASS
        return payload, checks, status
