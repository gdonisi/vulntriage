"""Tests for the evaluation harness: metrics, ground truth, and experiment run."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulntriage.evaluation import (
    ExperimentConfig,
    ModelSpec,
    RunResult,
    cvss_only_rank_values,
    estimate_manual_seconds,
    gt_value,
    load_ground_truth,
    maturity_to_label,
    precision_recall_f1,
    run_experiment,
    spearman_rank,
    validate_config,
)
from vulntriage.llm import OpenAICompatibleClient
from vulntriage.models import Exploitability, PrioritizedFinding

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def test_client_tracks_split_usage_without_treating_missing_counts_as_zero(monkeypatch):
    client = OpenAICompatibleClient(
        base_url="http://localhost:1234/v1", api_key=None, model="mock", local=True
    )
    usages = iter(
        [
            SimpleNamespace(prompt_tokens=10, completion_tokens=2, total_tokens=12),
            SimpleNamespace(prompt_tokens=3, completion_tokens=0, total_tokens=3),
            SimpleNamespace(prompt_tokens=4, total_tokens=5),
            SimpleNamespace(prompt_tokens=1, completion_tokens=1, total_tokens=2),
        ]
    )
    choice = SimpleNamespace(message=SimpleNamespace(content="response"))
    monkeypatch.setattr(
        client._client.chat.completions,
        "create",
        lambda **kwargs: SimpleNamespace(choices=[choice], usage=next(usages)),
    )

    client.complete("system", "user")
    client.complete("system", "user")
    assert (client.total_tokens, client.input_tokens, client.output_tokens) == (15, 13, 2)

    client.complete("system", "user")
    client.complete("system", "user")
    assert (client.total_tokens, client.input_tokens, client.output_tokens) == (22, 18, None)


# --------------------------------------------------------------------------- #
# Ground truth mapping (Task 5.1)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "maturity,expected",
    [
        ("H", "High"),
        ("F", "High"),
        ("P", "Medium"),
        ("U", "Low"),
        ("X", None),
        (None, None),
        ("x", None),
    ],
)
def test_maturity_to_label(maturity, expected):
    assert maturity_to_label(maturity) == expected


def test_gt_value_orders_by_class_then_cvss():
    assert gt_value("High", 9.8) > gt_value("Medium", 9.8)
    assert gt_value("Medium", 5.0) > gt_value("Low", 9.8)
    assert gt_value("High", 9.8) > gt_value("High", 5.0)


def test_load_ground_truth_real_dataset():
    gt = load_ground_truth(DATA_DIR / "synthetic_findings.json")
    assert "synthetic-0" in gt
    assert gt["synthetic-0"]["exploit_maturity"] == "H"


# --------------------------------------------------------------------------- #
# Metric functions (Task 5.2)
# --------------------------------------------------------------------------- #


def test_precision_recall_f1_perfect():
    prf = precision_recall_f1(["High", "Medium", "Low"], ["High", "Medium", "Low"])
    assert prf["precision"] == 1.0
    assert prf["recall"] == 1.0
    assert prf["f1"] == 1.0


def test_precision_recall_f1_with_absent_classes():
    labels = ["High", "High", "Medium"]
    assert precision_recall_f1(labels, labels)["f1"] == 1.0
    assert precision_recall_f1(["Low", "High", "Medium"], labels)["f1"] == pytest.approx(
        0.8333
    )
    assert precision_recall_f1([], []) == {"precision": None, "recall": None, "f1": None}


def test_precision_recall_f1_partial():
    prf = precision_recall_f1(
        ["High", "High", "Medium", "Low"], ["High", "Medium", "Medium", "Low"]
    )
    assert 0.0 < prf["f1"] < 1.0
    assert prf["recall"] == pytest.approx(5 / 6, abs=0.01) or prf["recall"] > 0


def test_spearman_perfect_correlation():
    assert spearman_rank([1, 2, 3, 4], [1, 2, 3, 4]) == 1.0


def test_spearman_too_few_samples():
    assert spearman_rank([1], [1]) == 0.0


def test_cvss_only_rank_values_handles_nulls():
    findings = [
        PrioritizedFinding(
            id=str(i),
            source="s",
            host="h",
            description="d",
            cvss=cv,
            raw={},
            context="c",
            enrichment_model="m",
            exploitability=Exploitability.LOW,
            scoring_model="m",
        )
        for i, cv in enumerate([9.8, None, 5.0])
    ]
    vals = cvss_only_rank_values(findings)
    assert vals == [9.8, 0.0, 5.0]


def test_estimate_manual_seconds():
    assert estimate_manual_seconds([1, 2, 3, 4]) == 1200.0
    assert estimate_manual_seconds([], seconds_per_finding=100) == 0.0


# --------------------------------------------------------------------------- #
# Mini experiment run (Task 5.5)
# --------------------------------------------------------------------------- #


def _fake_run_once(input_path, client, **kw):
    """Canned run_once returning findings whose labels match ground truth."""
    items = json.loads(Path(input_path).read_text())
    prioritized = []
    for i, it in enumerate(items):
        lbl = it["ground_truth"]["label"]
        exp = {
            "High": Exploitability.HIGH,
            "Medium": Exploitability.MEDIUM,
            "Low": Exploitability.LOW,
        }[lbl]
        prioritized.append(
            PrioritizedFinding(
                id=it["id"],
                source="synthetic",
                host=it["host"],
                port=it.get("port"),
                service=it.get("service"),
                description=it["description"],
                cvss=it.get("cvss"),
                cve=it.get("cve"),
                raw=it,
                context="c",
                enrichment_model="m",
                exploitability=exp,
                exploitability_rationale="r",
                scoring_model="m",
                asset_criticality=0.5,
                risk_score=gt_value(lbl, it.get("cvss")),
                rank=i + 1,
            )
        )
    return RunResult(
        scored=[],
        prioritized=prioritized,
        remediated=None,
        latencies={"total": 1.0},
        total_tokens=42,
        wall_clock=1.0,
        condition={},
    )


class _DummyClient:
    def __init__(self, model):
        self.model = model
        self.total_tokens = 5
        self.input_tokens = 3
        self.output_tokens = 2

    def complete(self, system, user):
        return '{"steps": ["Apply the supported update."], "rationale": "Test remediation."}'


@pytest.mark.parametrize("output_tokens", [12, None])
def test_run_experiment_mini(tmp_path, monkeypatch, output_tokens):
    import vulntriage.evaluation as ev

    monkeypatch.setattr(
        ev, "make_client", lambda p, m, reasoning_effort=None, **kw: _DummyClient(m)
    )
    shared_runs = []

    def run_once(*args, **kwargs):
        assert kwargs["remediate"] is False
        result = _fake_run_once(*args, **kwargs)
        shared_runs.append(result.prioritized)
        result.input_tokens = 30
        result.output_tokens = output_tokens
        return result

    monkeypatch.setattr(ev, "run_once", run_once)

    cfg = ExperimentConfig(
        input_path=str(DATA_DIR / "synthetic_findings.json"),
        asset_registry=str(DATA_DIR / "assets.yaml"),
        kb_path=str(DATA_DIR / "cve_kb.json"),
        models=[ModelSpec("custom", "mock-a", "https://example.invalid/v1", "example-secret")],
        prompt_strategies=["few-shot", "zero-shot"],
        rag_conditions=[True, False],
        repeats=2,
        output_dir=str(tmp_path),
    )
    out = run_experiment(cfg)

    with open(tmp_path / "results.csv") as f:
        rows = list(csv.DictReader(f))
    # 1 model x 2 strategies x 2 rag x 2 repeats = 8 rows
    assert len(rows) == 8
    assert len(shared_runs) == 4
    for row in rows:
        assert row["total_tokens"] == "47"
        assert row["input_tokens"] == "33"
        assert row["output_tokens"] == ("" if output_tokens is None else "14")
        assert row["n_grounded"] == ("20" if row["rag"] == "True" else "0")
        assert row["n_with_steps"] == "20"
    metrics = (tmp_path / "metrics.json").read_text()
    assert "example-secret" not in metrics
    assert "api_key" not in metrics
    assert out["format_version"] == 2
    assert len(out["cells"]) == 4
    assert "cvss_only_spearman" in out["baselines"]
    assert out["baselines"]["classification_support"] == {"High": 7, "Medium": 3, "Low": 1}
    assert set(out["baselines"]["cvss_only_classification"]) == {"precision", "recall", "f1"}
    assert "manual_triage_seconds" in out["baselines"]
    review = json.loads((tmp_path / "remediation_review.json").read_text())
    assert len(review["candidates"]) == 160
    pairs = {}
    for candidate in review["candidates"]:
        assert candidate["correctness"] is None
        assert candidate["applicability"] is None
        assert candidate["actionability"] is None
        assert candidate["critical_error"] is None
        assert "rag" not in candidate and "pair_id" not in candidate
        entry = out["remediation_review_index"][candidate["id"]]
        pairs.setdefault(entry["pair_id"], []).append(entry["rag"])
    assert len(pairs) == 80
    assert all(sorted(conditions) == [False, True] for conditions in pairs.values())
    # Perfect prediction -> F1 should be 1.0 in every cell.
    for cell in out["cells"].values():
        assert cell["f1"]["mean"] == 1.0
        assert cell["input_tokens"] == {"mean": 33.0, "std": 0.0}
        assert cell["output_tokens"] == {
            "mean": None if output_tokens is None else output_tokens + 2,
            "std": None if output_tokens is None else 0.0,
        }


@pytest.mark.parametrize(("field", "value", "message"), [
    ("repeats", 0, "positive integer"),
    ("repeats", True, "positive integer"),
    ("prompt_strategies", ["typo"], "Prompt strategies"),
    ("rag_conditions", [1], "boolean"),
    ("models", [], "at least one model"),
    ("models", [ModelSpec("lmstudio", "m"), ModelSpec("lmstudio", "m")], "Duplicate"),
])
def test_invalid_evaluation_config(field, value, message):
    config = ExperimentConfig(input_path="unused.json", models=[ModelSpec("lmstudio", "m")])
    setattr(config, field, value)
    with pytest.raises(ValueError, match=message):
        validate_config(config)
