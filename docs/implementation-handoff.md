# Vulntriage implementation handoff for the thesis review

Review [Chapter 5](../../chapters/chapter5.typ) for the current implementation
and [Chapter 6](../../chapters/chapter6.typ) for the evaluation protocol. Check
[Chapter 7](../../chapters/chapter7.typ) and the discussion only where they
describe capabilities of the current code. The archived July grid and the new
harness describe different experimental protocols.

## Evaluation protocol

- **Pairing.** For each model, prompt strategy and repetition, `run_experiment()`
  runs enrichment, scoring and prioritization once. It passes the same
  prioritized findings to each remediation condition. Remediation uses a
  separate client per condition with the same model configuration. The harness
  reverses condition order on alternating repetitions. With one model, two
  strategies and three repetitions, the new harness produces six upstream runs
  and twelve condition rows. For RQ1 and RQ2, count three upstream repetitions
  per strategy. The two RAG rows within a repetition share classification and
  ranking results.
- **Classification.** Macro precision, recall and F1 average over classes with
  ground-truth support. A supported class with no predictions receives zero
  precision. With no labeled findings, the aggregate classification values
  are null. The original dataset has High 7, Medium 3 and Low 1. The A1
  dataset has High 10, Medium 1 and Low 0. Report the support when comparing
  these datasets. The maturity mapping continues to exclude E=X from
  classification and include those findings in ranking.
- **Deterministic comparison.** Version 2 adds a CVSS-only classification
  baseline using High for CVSS at least 7, Medium for CVSS from 4 up to 7,
  and Low below 4. It substitutes 5.0 for missing CVSS. The scorer's existing
  fallback remains Medium from 7 and Low otherwise. The new baseline is a
  severity-based heuristic for comparison with CVSS-E labels. Chapter 7's
  historical majority-class, scorer-fallback, EPSS and KEV comparisons belong
  to their own analyses. The harness's Spearman reference and CVSS-only
  ranking keep their existing treatment of missing CVSS. The chapter's
  retrospective uniform-imputation analysis is separate from those outputs.
- **Fallbacks and cost.** The scorer records `scoring_fallback` when it uses
  CVSS after an invalid or missing model label. In ensemble triage it flags
  a finding if any participating client used that fallback. The experiment
  exports fallback counts for all and for labeled findings. Time and token
  totals in each row include the shared stages plus the condition's own
  remediation. Summing the rows double-counts shared work. The harness
  also exports remediation duration, grounding hits counted by finding,
  and the count of findings with at least one step. Missing input or output
  token reporting propagates to a null split total. The manual baseline
  still uses 300 seconds per finding as an estimate.
- **Review of remediation.** When the grid has both RAG conditions,
  `remediation_review.json` contains shuffled candidates with opaque IDs and
  finding context. It leaves correctness, applicability, actionability and
  critical-error judgments blank for reviewers. The
  `remediation_review_index` in `metrics.json` maps each candidate to its pair,
  model, strategy, repetition, condition and whether the knowledge base
  supplied grounding. Give reviewers only the candidate file until they
  submit their judgments. The export covers findings in the configured grid.
  Chapter 7's six-finding sample and two independent reviews still need to
  be carried out to report scores, differences or agreement.
- **Configuration and exports.** The harness validates nonempty model and
  condition grids, positive integer repetitions, supported prompt strategies,
  unique model identities and dataset IDs, and a nonempty knowledge base for
  RAG-on. The example config uses a unique default output directory.
  `--output` can override the destination in an evaluation config. Single-model
  CLI evaluation now forwards `--reasoning-effort`. Version 2 publishes the
  CSV and review file before the JSON summary. The summary allowlists model
  metadata and excludes keys and endpoint URLs.

See [evaluation.py](../src/vulntriage/evaluation.py),
[scorer.py](../src/vulntriage/scorer.py) and the
[evaluation usage notes](../README.md#evaluation-harness).

## Triage, webapp and tests

- **Scoring and ranking.** The parser treats malformed, non-finite and
  out-of-range scanner CVSS values as missing and preserves valid zeroes.
  The enricher and scorer now include an explicit zero in the prompt.
  Asset criticality must be finite and within 0–1. The risk score weights
  and Pydantic model inheritance are unchanged. Ensemble vote keys reserve
  literal model names before adding duplicate suffixes. An explicit quorum
  must be an integer from `floor(N/2)+1` to `N`. The `Unresolved` flag and
  deterministic tie-break still determine how a contested finding appears
  and ranks. See [models.py](../src/vulntriage/models.py),
  [parser.py](../src/vulntriage/parser.py),
  [prioritizer.py](../src/vulntriage/prioritizer.py) and
  [scorer.py](../src/vulntriage/scorer.py).
- **Run identity and recovery.** New default directories use a UTC timestamp
  and a 12-digit hexadecimal suffix. Atomic directory creation handles
  simultaneous allocations. New web runs and default CLI triage runs write
  an atomically replaced `run.json`. On reopening a run, its saved state
  distinguishes a failure with a partial report from a completed run with
  zero findings. Records in progress without a live worker appear interrupted.
  For directories created before `run.json`, the dashboard still infers state
  from artifacts so it can open historical HTML-only and PDF-only reports.
  Explicit output directories remain reusable. See
  [artifacts.py](../src/vulntriage/artifacts.py),
  [cli.py](../src/vulntriage/cli.py) and
  [webapp/runs.py](../src/vulntriage/webapp/runs.py).
- **Credentials and web interface.** Public run metadata allowlists fields
  for the status response and saved state. Provider keys are kept in memory
  for the worker and excluded from those outputs and new evaluation
  summaries. Web downloads also omit those fields from legacy evaluation
  summaries while preserving their original files on disk. The custom model
  picker sends credentials in the POST body and keeps the primary key scoped
  to its own endpoint. The web intake checks
  quorum and positive repeats. Uploads use filenames within the reserved run
  directory. The evaluation dossier polls its own status route, displays the
  classification baseline and class support, and can download the review
  candidates. See [webapp/app.py](../src/vulntriage/webapp/app.py),
  [app.js](../src/vulntriage/webapp/static/app.js) and
  [eval_detail.html](../src/vulntriage/webapp/templates/eval_detail.html).
- **Verification.** The regression suite covers fixed-timestamp allocation,
  partial-run recovery, zero-finding success, credential filtering, invalid
  scores and quorum, vote-key collisions, absent classes, malformed grids,
  paired remediation, SDK model listing, and split token aggregation. On
  Python 3.15, all 130 tests passed with 80% line coverage, including actual
  PDF generation. The [README](../README.md#tests) lists the native PDF
  dependencies and local test commands for macOS and Ubuntu. Ruff, JavaScript
  syntax and the locked dependency check passed locally. Live provider
  evaluation and human remediation review were outside this verification.

## Which thesis claims to check

- In Chapter 5, review the model fields, web recovery description and test
  count. In Chapter 4 or the CLI appendix, add the allowed quorum range if
  documenting the current implementation.
- In Chapter 6, date the original independent-run procedure, three-class
  macro average and six runs per prompt strategy as characteristics of the
  July experiment. Use the paired design and support-based average only
  when describing the current harness or future runs. Report timings and
  tokens using the accounting method of the corresponding experiment.
- Keep Chapter 7's archived numerical tables tied to
  `output/eval/20260709-194332-2c9f1b/`. This change did not regenerate the July
  grid or produce new LLM measurements or reviewer scores. Only the
  procedure and export for collecting remediation judgments are implemented.
