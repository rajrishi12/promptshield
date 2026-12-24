"""Evaluate the guard against public, synthetic labels, without printing input text."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Iterable

from .guard import Decision, assess


@dataclass(frozen=True)
class Case:
    id: str
    label: str
    text: str


def load_cases(path: Path) -> list[Case]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("case data must be a JSON array")
    cases = []
    seen = set()
    for item in data:
        if not isinstance(item, dict):
            raise ValueError("each case must be a JSON object")
        if set(item) != {"id", "label", "text"}:
            raise ValueError("each case must have exactly id, label and text")
        case = Case(item["id"], item["label"], item["text"])
        if not isinstance(case.id, str) or not case.id or len(case.id) > 64:
            raise ValueError("invalid case id")
        if case.id in seen:
            raise ValueError("duplicate case id")
        if case.label not in ("benign", "suspicious") or not isinstance(case.text, str):
            raise ValueError("invalid label or case text")
        seen.add(case.id)
        cases.append(case)
    if not cases:
        raise ValueError("at least one case is required")
    return cases


def divide(n: int, d: int) -> float:
    return round(n / d, 4) if d else 0.0


def evaluate(cases: Iterable[Case]) -> dict:
    # In this evaluation, review and block both count as intercepted.
    tp = tn = fp = fn = redacted = 0
    rows = []
    for index, case in enumerate(cases, start=1):
        result, _ = assess(case.text)
        expected = case.label == "suspicious"
        intercepted = result.decision is not Decision.ALLOW
        tp += expected and intercepted
        tn += not expected and not intercepted
        fp += not expected and intercepted
        fn += expected and not intercepted
        redacted += sum(result.redactions.values())
        rows.append({"case_number": index, "expected": case.label, **result.to_dict()})
    total = tp + tn + fp + fn
    return {
        "cases": total,
        "positive_definition": "suspicious input intercepted (review or block)",
        "confusion_matrix": {"true_positive": tp, "true_negative": tn, "false_positive": fp, "false_negative": fn},
        "metrics": {
            "accuracy": divide(tp + tn, total),
            "precision": divide(tp, tp + fp),
            "recall": divide(tp, tp + fn),
            "f1": divide(2 * tp, 2 * tp + fp + fn),
            "redaction_matches": redacted,
        },
        "results": rows,
    }
