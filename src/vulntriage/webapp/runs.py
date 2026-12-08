"""In-memory run registry and background worker for triage / eval runs.

A "run" is just a timestamped directory under ``output/runs/`` (triage) or
``output/eval/`` (eval); the filesystem is the source of truth. This module
tracks live runs in memory and opens saved run metadata on demand after restart.

Pipeline progress is captured by redirecting the worker's ``sys.stdout`` into
a small ring buffer — the same ``print()`` lines the CLI emits become the live
progress feed, with no instrumentation of the pipeline itself.
"""

from __future__ import annotations

import contextlib
import io
import json
import logging
import re
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..artifacts import create_run_dir, write_json
from ..evaluation import ExperimentConfig, ModelSpec, run_experiment
from ..llm import make_client
from ..parser import parse
from ..pipeline import finding_counts, run_pipeline
from ..scanner import run_nuclei

RUNS_ROOT = Path("output/runs")
EVAL_ROOT = Path("output/eval")
MAX_PROGRESS_LINES = 400

# Run states.
PENDING = "pending"
RUNNING = "running"
DONE = "done"
FAILED = "failed"
INTERRUPTED = "interrupted"
_LOGGER = logging.getLogger(__name__)
_PUBLIC_PARAMS = (
    "input_path", "input_paths", "scan_target", "provider", "model", "reasoning_effort",
    "local_only", "remediate", "use_rag", "kb_path", "prompt_strategy", "asset_registry",
    "save_intermediates", "custom_local", "quorum", "repeats",
)


@dataclass
class RunRecord:
    """A live or on-disk run."""

    run_id: str
    kind: str  # "triage" | "eval"
    run_dir: Path
    state: str = PENDING
    started_at: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    api_key: str | None = field(default=None, repr=False)
    progress: list[str] = field(default_factory=list)
    error: str | None = None
    # Triage only:
    counts: dict[str, int] = field(default_factory=dict)
    # Eval only:
    metrics_path: Path | None = None

    def to_status(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "kind": self.kind,
            "state": self.state,
            "started_at": self.started_at,
            "params": self.public_params(),
            "progress": self.progress[-40:],
            "error": self.error,
            "counts": self.counts,
            "has_report_html": (self.run_dir / "report.html").exists(),
            "has_report_pdf": (self.run_dir / "report.pdf").exists(),
            "has_metrics": self.metrics_path.exists() if self.metrics_path else False,
        }

    def public_params(self) -> dict[str, Any]:
        params = {key: self.params[key] for key in _PUBLIC_PARAMS if key in self.params}
        if "ensemble" in self.params:
            params["ensemble"] = [
                {key: member[key] for key in ("provider", "model", "local") if key in member}
                for member in self.params["ensemble"]
            ]
        return params

    def persist(self, state: str) -> None:
        write_json(self.run_dir / "run.json", {
            "state": state,
            "params": self.public_params(),
            "counts": self.counts,
            "error": self.error,
        })
        self.state = state


class _StdoutCapture(io.TextIOBase):
    """Per-run stdout capturing lines into a run's progress buffer."""

    def __init__(self, record: RunRecord) -> None:
        self._record = record
        self._buf = ""

    def write(self, s: str) -> int:
        if not s:
            return 0
        self._buf += s
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            if line:
                self._record.progress.append(line)
                if len(self._record.progress) > MAX_PROGRESS_LINES:
                    del self._record.progress[:-MAX_PROGRESS_LINES]
        return len(s)

    def flush(self) -> None:  # noqa: D401
        pass


class _ThreadStdoutProxy(io.TextIOBase):
    """A ``sys.stdout`` that routes each thread's writes to its active capture.

    ``contextlib.redirect_stdout`` swaps the process-global ``sys.stdout``, so
    two concurrent worker threads clobber each other's capture and, worse, can
    leave a dead capture installed as ``sys.stdout`` (swallowing uvicorn logs).
    This proxy is installed once and dispatches on a thread-local: a thread
    with an active capture (via :func:`_capture_stdout`) writes there; every
    other thread (CLI prints, uvicorn logs) falls through to the real stdout.
    """

    def __init__(self, real: Any) -> None:
        self._real = real

    @property
    def _current(self) -> _StdoutCapture | None:
        return getattr(_thread_captures, "current", None)

    def write(self, s: str) -> int:
        cap = self._current
        if cap is not None:
            return cap.write(s)
        return self._real.write(s)

    def flush(self) -> None:
        cap = self._current
        if cap is not None:
            cap.flush()
            return
        return self._real.flush()

    def __getattr__(self, name: str) -> Any:
        # isatty(), encoding, fileno(), … — delegate to the real stream.
        return getattr(self._real, name)


# Per-thread active capture (set by _capture_stdout). None on the main thread
# and on any worker thread outside its capture window.
_thread_captures = threading.local()

# Install the proxy exactly once, wrapping whatever stdout is current. When no
# capture is active for a thread the proxy is a transparent passthrough, so
# CLI/pytest/uvicorn output is unaffected.
if not isinstance(sys.stdout, _ThreadStdoutProxy):
    sys.stdout = _ThreadStdoutProxy(sys.stdout)


@contextlib.contextmanager
def _capture_stdout(record: RunRecord):
    """Activate *record*'s progress capture for the current thread only."""
    cap = _StdoutCapture(record)
    prev = getattr(_thread_captures, "current", None)
    _thread_captures.current = cap
    try:
        yield
    finally:
        _thread_captures.current = prev


class RunRegistry:
    """Thread-safe registry of in-flight runs."""

    def __init__(self) -> None:
        self._runs: dict[str, RunRecord] = {}
        self._lock = threading.Lock()

    def add(self, record: RunRecord) -> RunRecord:
        with self._lock:
            self._runs[record.run_id] = record
        return record

    def get(self, run_id: str) -> RunRecord | None:
        return self._runs.get(run_id)

    def all_runs(self) -> list[RunRecord]:
        return list(self._runs.values())

    def remove(self, run_id: str) -> None:
        with self._lock:
            self._runs.pop(run_id, None)


registry = RunRegistry()


def _started_at_from_run_id(run_id: str) -> str:
    """Best-effort 'YYYYMMDD-HHMMSS' started_at from a timestamped run ID.

    Uses the 15-char timestamp prefix when present so live and recovered runs
    share the same date+time (rather than only the date).
    """
    if len(run_id) >= 15 and run_id[:8].isdigit() and run_id[8] == "-":
        return run_id[:15]
    return run_id


def reserve_triage_dir() -> Path:
    return create_run_dir(RUNS_ROOT, datetime.now(tz=UTC).strftime("%Y%m%d-%H%M%S"))


def _start_worker(record: RunRecord, worker: Callable[[RunRecord], None]) -> str:
    record.persist(PENDING)
    registry.add(record)
    thread = threading.Thread(
        target=_run_worker,
        args=(record, worker),
        daemon=True,
        name=f"{record.kind}-{record.run_id}",
    )
    try:
        thread.start()
    except RuntimeError:
        record.error = "Could not start the background worker."
        record.persist(FAILED)
        raise
    return record.run_id


def _run_worker(record: RunRecord, worker: Callable[[RunRecord], None]) -> None:
    try:
        record.persist(RUNNING)
        worker(record)
        record.persist(DONE)
    except Exception as exc:
        message = f"{type(exc).__name__}: {exc}"
        secrets = [record.api_key, record.params.get("custom_base_url")]
        for member in record.params.get("ensemble", []):
            secrets.extend((member.get("api_key"), member.get("base_url")))
        for secret in sorted((value for value in secrets if value), key=len, reverse=True):
            message = message.replace(secret, "[redacted]")
        record.error = message
        record.progress.append(f"[error] {record.error}")
        try:
            record.persist(FAILED)
        except OSError:
            record.state = FAILED
            _LOGGER.error("Could not persist failure for run %s", record.run_id)
    finally:
        record.api_key = None
        for member in record.params.get("ensemble", []):
            member.pop("api_key", None)


# --------------------------------------------------------------------------- #
# Triage worker
# --------------------------------------------------------------------------- #


def start_triage(
    *,
    input_paths: list[str],
    provider: str,
    model: str,
    reasoning_effort: str | None,
    local_only: bool,
    remediate: bool,
    use_rag: bool,
    kb_path: str,
    prompt_strategy: str,
    asset_registry: str | None,
    save_intermediates: bool,
    ensemble: list[dict[str, object]] | None = None,
    quorum: int | None = None,
    custom_base_url: str | None = None,
    api_key: str | None = None,
    custom_local: bool = False,
    run_id: str | None = None,
) -> str:
    """Create a run record, spawn the worker, and return the run id.

    *run_id* lets the caller preallocate the run dir (e.g. so webapp uploads
    land inside it before the worker starts); when omitted a fresh id is made.
    """
    run_dir = RUNS_ROOT / run_id if run_id else reserve_triage_dir()
    run_id = run_dir.name
    run_dir.mkdir(parents=True, exist_ok=True)
    params: dict[str, Any] = {
        "input_paths": input_paths,
        "provider": provider,
        "model": model,
        "reasoning_effort": reasoning_effort,
        "local_only": local_only,
        "remediate": remediate,
        "use_rag": use_rag,
        "kb_path": kb_path,
        "prompt_strategy": prompt_strategy,
        "asset_registry": asset_registry,
        "save_intermediates": save_intermediates,
        "custom_base_url": custom_base_url,
        "custom_local": custom_local,
    }
    if ensemble:
        params["ensemble"] = [dict(member) for member in ensemble]
        params["quorum"] = quorum
    record = RunRecord(
        run_id=run_id,
        kind="triage",
        run_dir=run_dir,
        state=PENDING,
        started_at=_started_at_from_run_id(run_id),
        params=params,
        api_key=api_key,
    )
    return _start_worker(record, _triage_worker)


def _build_scoring_clients(record: RunRecord, primary_client: Any) -> list[Any] | None:
    """Build the ensemble scoring client list from record.params, if any."""
    p = record.params
    ensemble = p.get("ensemble")
    if not ensemble:
        return None
    clients = [primary_client]
    for m in ensemble:
        clients.append(
            make_client(
                m["provider"],
                m["model"],
                reasoning_effort=p["reasoning_effort"],
                base_url=m.get("base_url"),
                # Each member resolves its own credentials from its provider's
                # env var (or stays keyless for local/custom servers). Never
                # forward the primary's api_key: it belongs to a different
                # endpoint and would leak the custom credential to, e.g.,
                # api.openai.com.
                api_key=m.get("api_key"),
                local=m.get("local", False),
            )
        )
    return clients


def _triage_worker(record: RunRecord) -> None:
    p = record.params
    # make_client doesn't print and may raise (bad custom config); keep it
    # outside the capture so its error trace is recorded directly.
    client = make_client(
        p["provider"],
        p["model"],
        reasoning_effort=p["reasoning_effort"],
        base_url=p.get("custom_base_url"),
        api_key=record.api_key,
        local=p.get("custom_local", False),
    )
    scoring_clients = _build_scoring_clients(record, client)
    # Parse (and its progress prints) run inside the capture so the run's
    # progress feed sees them, just like the scan worker.
    with _capture_stdout(record):
        findings: list = []
        for ip in p["input_paths"]:
            parsed = parse(ip)
            findings.extend(parsed)
            print(f"[pipeline] parsed {len(parsed)} findings from {ip}")
        if not findings:
            print("[pipeline] no findings to process")
            record.counts = finding_counts([])
            return
        result = run_pipeline(
            findings,
            client,
            out_dir=record.run_dir,
            # Webapp always renders both HTML (for the in-app iframe) and
            # PDF (for the download control), regardless of --remediate.
            output_format="both",
            remediate=p["remediate"],
            use_rag=p["use_rag"],
            kb_path=p["kb_path"],
            prompt_strategy=p["prompt_strategy"],
            asset_registry=p["asset_registry"],
            save_intermediates_flag=p["save_intermediates"],
            scoring_clients=scoring_clients,
            scoring_quorum=p.get("quorum"),
        )
    record.counts = finding_counts(result.prioritized)



def start_triage_scan(
    *,
    target: str,
    provider: str,
    model: str,
    reasoning_effort: str | None,
    local_only: bool,
    remediate: bool,
    use_rag: bool,
    kb_path: str,
    prompt_strategy: str,
    asset_registry: str | None,
    save_intermediates: bool,
    ensemble: list[dict[str, object]] | None = None,
    quorum: int | None = None,
    custom_base_url: str | None = None,
    api_key: str | None = None,
    custom_local: bool = False,
) -> str:
    """Run a nuclei scan against *target*, then continue straight into triage."""
    run_dir = reserve_triage_dir()
    run_id = run_dir.name
    record = RunRecord(
        run_id=run_id,
        kind="triage",
        run_dir=run_dir,
        state=PENDING,
        started_at=_started_at_from_run_id(run_id),
        api_key=api_key,
        params={
            "scan_target": target,
            "provider": provider,
            "model": model,
            "reasoning_effort": reasoning_effort,
            "local_only": local_only,
            "remediate": remediate,
            "use_rag": use_rag,
            "kb_path": kb_path,
            "prompt_strategy": prompt_strategy,
            "asset_registry": asset_registry,
            "save_intermediates": save_intermediates,
            "custom_base_url": custom_base_url,
            "custom_local": custom_local,
        },
    )
    if ensemble:
        record.params["ensemble"] = [dict(member) for member in ensemble]
        record.params["quorum"] = quorum
    return _start_worker(record, _triage_scan_worker)


def _triage_scan_worker(record: RunRecord) -> None:
    p = record.params
    with _capture_stdout(record):
        # Stage 1: scan.
        out_path = record.run_dir / "nuclei_scan.jsonl"
        run_nuclei(p["scan_target"], out_path)
        print(f"[pipeline] nuclei scan output saved to {out_path}")
        findings = parse(str(out_path))
        if not findings:
            print("[pipeline] no findings to process")
            record.counts = finding_counts([])
            return
        client = make_client(
            p["provider"],
            p["model"],
            reasoning_effort=p["reasoning_effort"],
            base_url=p.get("custom_base_url"),
            api_key=record.api_key,
            local=p.get("custom_local", False),
        )
        scoring_clients = _build_scoring_clients(record, client)
        result = run_pipeline(
            findings,
            client,
            out_dir=record.run_dir,
            # Always both so the PDF is downloadable from the dossier.
            output_format="both",
            remediate=p["remediate"],
            use_rag=p["use_rag"],
            kb_path=p["kb_path"],
            prompt_strategy=p["prompt_strategy"],
            asset_registry=p["asset_registry"],
            save_intermediates_flag=p["save_intermediates"],
            scoring_clients=scoring_clients,
            scoring_quorum=p.get("quorum"),
        )
    record.counts = finding_counts(result.prioritized)



# --------------------------------------------------------------------------- #
# Eval worker
# --------------------------------------------------------------------------- #


def start_eval(
    *,
    input_path: str,
    provider: str,
    model: str,
    repeats: int,
    local_only: bool,
    custom_base_url: str | None = None,
    api_key: str | None = None,
    custom_local: bool = False,
) -> str:
    ts = datetime.now(tz=UTC).strftime("%Y%m%d-%H%M%S")
    run_dir = create_run_dir(EVAL_ROOT, ts)
    run_id = run_dir.name
    record = RunRecord(
        run_id=run_id,
        kind="eval",
        run_dir=run_dir,
        state=PENDING,
        started_at=ts,
        api_key=api_key,
        params={
            "input_path": input_path,
            "provider": provider,
            "model": model,
            "repeats": repeats,
            "local_only": local_only,
            "custom_base_url": custom_base_url,
            "custom_local": custom_local,
        },
        metrics_path=run_dir / "metrics.json",
    )
    return _start_worker(record, _eval_worker)


def _eval_worker(record: RunRecord) -> None:
    p = record.params
    config = ExperimentConfig(
        input_path=p["input_path"],
        models=[
            ModelSpec(
                p["provider"],
                p["model"],
                base_url=p.get("custom_base_url"),
                api_key=record.api_key,
                local=p.get("custom_local", False),
            )
        ],
        prompt_strategies=["few-shot", "zero-shot"],
        rag_conditions=[True, False],
        repeats=p["repeats"],
        output_dir=str(record.run_dir),
    )
    with _capture_stdout(record):
        run_experiment(config)



# --------------------------------------------------------------------------- #
# Disk discovery + recovery
# --------------------------------------------------------------------------- #


def list_run_dirs() -> list[Path]:
    """List triage run directories, newest first."""
    if not RUNS_ROOT.exists():
        return []
    return sorted(
        (d for d in RUNS_ROOT.iterdir() if d.is_dir()),
        key=lambda d: d.name,
        reverse=True,
    )


def list_eval_dirs() -> list[Path]:
    if not EVAL_ROOT.exists():
        return []
    return sorted(
        (d for d in EVAL_ROOT.iterdir() if d.is_dir()),
        key=lambda d: d.name,
        reverse=True,
    )


def record_from_disk(run_id: str, kind: str) -> RunRecord:
    """Build a read-only record for a past run from disk (not in the live registry)."""
    root = RUNS_ROOT if kind == "triage" else EVAL_ROOT
    d = root / run_id
    rec = RunRecord(
        run_id=run_id,
        kind=kind,
        run_dir=d,
        state=INTERRUPTED,
        started_at=_started_at_from_run_id(run_id),
        metrics_path=(d / "metrics.json") if kind == "eval" else None,
    )
    try:
        saved = json.loads((d / "run.json").read_text())
    except FileNotFoundError:
        # Historical triage already supports explicit HTML-only or PDF-only runs.
        artifacts = ("report.html", "report.pdf") if kind == "triage" else ("metrics.json",)
        if any((d / name).is_file() for name in artifacts):
            rec.state = DONE
    except (OSError, ValueError):
        pass
    else:
        if isinstance(saved, dict):
            state = saved.get("state")
            if state in (DONE, FAILED):
                rec.state = state
            params = saved.get("params")
            counts = saved.get("counts")
            error = saved.get("error")
            if isinstance(params, dict):
                rec.params = params
            if isinstance(counts, dict):
                rec.counts = counts
            if isinstance(error, str):
                rec.error = error
    if kind == "triage":
        _hydrate_params_from_report(rec)
    return rec


_META_LINE_RE = re.compile(r'<div class="meta">(.+?)</div>')


def _hydrate_params_from_report(record: RunRecord) -> None:
    """Try to extract provider/model from an existing report.html meta line."""
    if record.params.get("provider"):
        return  # already set (webapp-started runs store params)
    report_path = record.run_dir / "report.html"
    if not report_path.exists():
        return
    try:
        html = report_path.read_text()
    except OSError:
        return
    # Look for the meta line: "Generated by vulntriage · DATE [· provider / model]"
    m = _META_LINE_RE.search(html)
    if not m:
        return
    # Split on &middot; and look for a segment containing "/" (but not a URL).
    parts = [p.strip() for p in m.group(1).split("&middot;")]
    for part in parts:
        if "/" in part and "://" not in part:
            provider, _, model = part.partition("/")
            record.params["provider"] = provider.strip()
            record.params["model"] = model.strip()
            return
