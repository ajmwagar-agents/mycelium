#!/usr/bin/env python3
"""Validate the rnpx acceptance matrix v2 and bind receipts to a candidate."""
import hashlib
import json
import os
import sys

matrix_path, candidate_sha, stages_path = (sys.argv[1:4] + ["-", "-"])[:3]
result = {
    "path": matrix_path,
    "sha256": None,
    "schema": None,
    "matrix_version": None,
    "dependency_count": 0,
    "dependency_pass": 0,
    "dependency_blocked": 0,
    "missing_dependencies": [],
    "missing_receipts": [],
    "candidate_bound": False,
    "required_stages": [],
    "stage_missing": [],
    "stage_failed": [],
    "ok": False,
    "reason": None,
}
if not matrix_path or not os.path.isfile(matrix_path):
    result["reason"] = "canonical matrix v2 file missing"
    print(json.dumps(result))
    sys.exit(1)
try:
    raw = open(matrix_path, "rb").read()
    result["sha256"] = hashlib.sha256(raw).hexdigest()
    matrix = json.loads(raw)
except Exception as exc:  # noqa: BLE001
    result["reason"] = f"matrix parse failed: {exc}"
    print(json.dumps(result))
    sys.exit(1)

result["schema"] = matrix.get("schema")
result["matrix_version"] = matrix.get("matrix_version")
if result["schema"] != "muse.acceptance.matrix.v2" or result["matrix_version"] != "v2":
    result["reason"] = "schema/matrix_version is not muse.acceptance.matrix.v2/v2"
    print(json.dumps(result))
    sys.exit(1)

deps = matrix.get("dependencies") or []
result["dependency_count"] = len(deps)
seen = set()
for dep in deps:
    task = dep.get("task_id")
    if task in seen:
        result["missing_dependencies"].append(f"duplicate:{task}")
        continue
    seen.add(task)
    status = str(dep.get("status") or "").lower()
    receipt = dep.get("receipt") or {}
    bound = (
        receipt.get("candidate_sha256") == candidate_sha
        or (receipt.get("candidate") or {}).get("mycelium_sha256") == candidate_sha
    )
    if status == "pass":
        result["dependency_pass"] += 1
    else:
        result["dependency_blocked"] += 1
    if status != "pass":
        result["missing_dependencies"].append(task)
    if not bound:
        result["missing_receipts"].append(task)
if len(deps) != 38:
    result["reason"] = f"expected 38 dependencies, found {len(deps)}"
    print(json.dumps(result))
    sys.exit(1)
matrix_candidate = (matrix.get("candidate") or {}).get("mycelium_sha256")
result["candidate_bound"] = bool(deps) and not result["missing_receipts"] and matrix_candidate == candidate_sha
if matrix_candidate != candidate_sha:
    result["reason"] = "matrix candidate digest does not match the candidate sha256"

required = matrix.get("required_stages") or []
result["required_stages"] = required
if len(set(required)) < 19:
    result["reason"] = f"expected at least 19 unique required stages, found {len(set(required))}"

stage_status = {}
stage_evidence = bool(stages_path and stages_path != "-" and os.path.isfile(stages_path))
result["stage_evidence_provided"] = stage_evidence
if stage_evidence:
    for line in open(stages_path):
        parts = line.rstrip("\n").split("\t")
        if len(parts) >= 2:
            stage_status[parts[0]] = parts[1]
    result["stage_missing"] = [name for name in required if name not in stage_status]
    result["stage_failed"] = [name for name in required if stage_status.get(name) != "pass"]

result["ok"] = (
    not result["reason"]
    and not result["missing_dependencies"]
    and not result["missing_receipts"]
    and not result["stage_missing"]
    and not result["stage_failed"]
)
if result["ok"]:
    result["reason"] = None
elif not result["reason"]:
    if result["missing_dependencies"]:
        result["reason"] = "required dependencies are not pass"
    elif result["missing_receipts"]:
        result["reason"] = "dependency receipts are not bound to the candidate digest"
    else:
        result["reason"] = "required stages have no pass evidence"
print(json.dumps(result))
sys.exit(0 if result["ok"] else 1)
