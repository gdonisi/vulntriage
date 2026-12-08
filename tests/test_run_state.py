import json

import pytest
from fastapi.testclient import TestClient

from vulntriage.prioritizer import load_asset_registry
from vulntriage.webapp import runs
from vulntriage.webapp.app import app


@pytest.fixture
def run_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(runs, "RUNS_ROOT", tmp_path)
    directory = tmp_path / "test-run"
    directory.mkdir()
    return directory


def test_run_state_recovers_partial_and_legacy_reports(run_dir):
    record = runs.RunRecord(run_dir.name, "triage", run_dir)
    record.persist(runs.RUNNING)
    (run_dir / "report.html").write_text("<html></html>")
    assert runs.record_from_disk(run_dir.name, "triage").state == runs.INTERRUPTED

    legacy_dir = run_dir.parent / "legacy"
    legacy_dir.mkdir()
    (legacy_dir / "report.html").write_text("<html></html>")
    assert runs.record_from_disk(legacy_dir.name, "triage").state == runs.DONE


def test_run_state_persists_empty_success(run_dir, monkeypatch):
    monkeypatch.setattr(runs, "parse", lambda _: [])
    monkeypatch.setattr(runs, "make_client", lambda *args, **kwargs: object())
    record = runs.RunRecord(
        run_dir.name, "triage", run_dir,
        params={"input_paths": ["sample.json"], "provider": "mock", "model": "mock",
                "reasoning_effort": None},
    )
    runs._run_worker(record, runs._triage_worker)
    recovered = runs.record_from_disk(run_dir.name, "triage")
    assert recovered.state == runs.DONE
    assert recovered.counts == {"total": 0, "high": 0, "medium": 0, "low": 0, "unresolved": 0}
    assert not recovered.to_status()["has_report_html"]


def test_run_failure_keeps_credentials_out_of_public_state(run_dir):
    record = runs.RunRecord(
        run_dir.name, "triage", run_dir, api_key="synthetic-primary",
        params={
            "provider": "custom",
            "ensemble": [{"provider": "custom", "model": "extra", "api_key": "synthetic-extra"}],
        },
    )

    def fail(record):
        (record.run_dir / "report.html").write_text("<html></html>")
        raise RuntimeError("Provider error mentioning synthetic-primary and synthetic-extra")

    runs._run_worker(record, fail)
    recovered = runs.record_from_disk(run_dir.name, "triage")
    assert recovered.state == runs.FAILED
    assert recovered.to_status()["has_report_html"]
    for state in ((run_dir / "run.json").read_text(), json.dumps(record.to_status())):
        assert "synthetic-primary" not in state
        assert "synthetic-extra" not in state
        assert "api_key" not in state
    assert recovered.params["ensemble"] == [{"provider": "custom", "model": "extra"}]


def test_eval_status_and_review_download_use_saved_artifacts(run_dir, monkeypatch):
    monkeypatch.setattr(runs, "EVAL_ROOT", run_dir.parent)
    record = runs.RunRecord(run_dir.name, "eval", run_dir, params={"repeats": 1})
    record.persist(runs.DONE)
    metrics_path = run_dir / "metrics.json"
    metrics_path.write_text(json.dumps({
        "config": {"models": [
            {"provider": "custom", "model": "example", "api_key": "legacy-test-key"}
        ]},
    }))
    (run_dir / "remediation_review.json").write_text('{"candidates":[]}')
    with TestClient(app) as client:
        status = client.get(f"/eval/{run_dir.name}/status")
        review = client.get(f"/eval/{run_dir.name}/remediation-review")
        download = client.get(f"/eval/{run_dir.name}/metrics")
    assert status.json()["state"] == "done"
    assert status.json()["has_metrics"] is True
    assert review.json() == {"candidates": []}
    assert download.json()["config"]["models"] == [{"provider": "custom", "model": "example"}]
    assert "legacy-test-key" in metrics_path.read_text()


@pytest.mark.parametrize("value", ["nan", "inf", "-0.1", "1.01", "true"])
def test_asset_registry_rejects_invalid_criticality(tmp_path, value):
    path = tmp_path / "assets.yaml"
    path.write_text(f"localhost: {value}\n")
    with pytest.raises(ValueError, match="finite number between 0 and 1"):
        load_asset_registry(path)
