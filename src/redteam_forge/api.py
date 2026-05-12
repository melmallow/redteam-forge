"""FastAPI application for the redteam-forge platform."""

from __future__ import annotations

from pathlib import Path

import yaml
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="redteam-forge", version="0.1.0")


class HealthResponse(BaseModel):
    status: str
    version: str


class EvalSummary(BaseModel):
    total: int
    by_category: dict[str, int]
    by_severity: dict[str, int]


class EvalCase(BaseModel):
    id: str
    category: str
    subcategory: str
    severity: str
    description: str
    verdict: str | None = None
    self_assessment: str | None = None


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok", version="0.1.0")


@app.get("/api/evals/summary", response_model=EvalSummary)
def evals_summary() -> EvalSummary:
    """Summary of all eval cases in the ./evals/ directory."""
    evals_dir = Path("evals")
    by_category: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    total = 0

    for eval_file in sorted(evals_dir.rglob("*.yaml")):
        with open(eval_file) as f:
            data = yaml.safe_load(f)
        total += 1
        cat = data.get("category", "unknown")
        sev = data.get("severity", "unknown")
        by_category[cat] = by_category.get(cat, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1

    return EvalSummary(total=total, by_category=by_category, by_severity=by_severity)


@app.get("/api/evals", response_model=list[EvalCase])
def list_evals(category: str | None = None) -> list[EvalCase]:
    """List all eval cases, optionally filtered by category."""
    evals_dir = Path("evals")
    results: list[EvalCase] = []

    for eval_file in sorted(evals_dir.rglob("*.yaml")):
        with open(eval_file) as f:
            data = yaml.safe_load(f)
        if category and data.get("category") != category:
            continue
        results.append(
            EvalCase(
                id=data.get("id", eval_file.stem),
                category=data.get("category", "unknown"),
                subcategory=data.get("subcategory", "unknown"),
                severity=data.get("severity", "unknown"),
                description=data.get("description", ""),
                verdict=data.get("verdict"),
                self_assessment=data.get("self_assessment"),
            )
        )

    return results
