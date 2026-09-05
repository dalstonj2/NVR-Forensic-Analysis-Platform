# Ollama LLM Anomaly Reporting Integration Report

## Purpose

This package contains the backend LLM-support module for detecting and reporting forensic anomalies in DVR/NVR evidence records. The module does not train a model yet. It prepares realistic synthetic forensic examples, detects anomalies using explainable rules, formats a forensic report, and creates a grounded prompt that can be sent to Ollama.

The website and API integration are intentionally not included in this zip because those parts belong to another member. This report explains what that member has to connect.

## Files Included

```text
backend/app/services/anomaly_reporting/__init__.py
backend/app/services/anomaly_reporting/anomaly_detector.py
backend/app/services/anomaly_reporting/report_formatter.py
backend/app/services/anomaly_reporting/rag_knowledge_base.jsonl
backend/app/services/anomaly_reporting/synthetic_data.py
backend/tests/test_anomaly_reporting.py
```

## What Each File Does

`__init__.py`

This file exposes the important functions from the module so other parts of the backend can import them cleanly.

Example:

```python
from app.services.anomaly_reporting import detect_anomalies, format_anomaly_report
```

`anomaly_detector.py`

This file performs the actual anomaly detection. It checks structured forensic data for suspicious or incomplete evidence conditions.

It can detect issues such as:

- SHA-256 hash mismatch
- missing baseline hash
- missing or failed evidence manifest
- missing evidence file
- unknown DVR/NVR vendor
- low parser confidence
- empty or broken chain of custody
- timeline gaps
- timestamp overlaps
- deleted footage segments
- failed recovery attempts

Important point: the LLM should not decide whether evidence is suspicious. This file does the decision-making using clear rules. The LLM only explains the result in report language.

`report_formatter.py`

This file converts the anomaly results into a proper forensic report format. It also creates the prompt that can be given to Ollama.

The report sections are:

- Case Information
- Evidence Integrity Summary
- Detected Anomalies
- Timeline Findings
- Chain of Custody Review
- Recovery and Parser Summary
- Final Examiner Notes

The Ollama prompt is grounded. It tells the LLM to use only the provided structured data and not invent evidence.

`synthetic_data.py`

This file contains realistic synthetic forensic records for development. The records are not real evidence, but they are designed to look closer to real DVR/NVR parser output than simple fake examples.

The samples include:

- Hikvision/HIKFS-style evidence
- Dahua/CP Plus DHFS/DHAV-style evidence
- Generic raw H.264 stream evidence

These samples include fields like magic bytes, filesystem names, parser confidence, hashes, recovery details, timeline gaps, custody sequence numbers, and manifest status.

`rag_knowledge_base.jsonl`

This file contains small RAG-ready knowledge chunks. Each line is one JSON object with an ID, category, title, and content. These chunks explain forensic concepts such as SHA-256 hashing, evidence manifests, chain of custody, Hikvision/Dahua/CP Plus format indicators, timeline gaps, recovery failures, and LLM safety boundaries.

This is not real case evidence. It is a starting knowledge base that can later be searched and added into the Ollama prompt before generating a report.

`test_anomaly_reporting.py`

This file tests whether the anomaly module works correctly. It checks that the module detects expected problems, produces report sections, creates grounded Ollama prompts, and uses parser-aligned synthetic data.

## Current Working Flow

1. Structured case data is received.
2. `detect_anomalies(case_data)` checks the data using rule-based forensic logic.
3. The result is a list of anomalies with severity, evidence, and recommended action.
4. `format_anomaly_report(case_data, anomalies)` creates a deterministic forensic report.
5. `build_ollama_report_prompt(case_data, anomalies)` creates a prompt for Ollama.
6. Ollama can then explain the anomaly results in readable report language.

## Why Rule-Based Detection Is Important

For a forensic platform, the system must be explainable. If the LLM alone says something is suspicious, it is difficult to prove why. So the safer design is:

```text
Rules detect the anomaly.
LLM explains the anomaly.
Examiner verifies the final report.
```

This is better for legal, academic, and forensic use because every finding can be traced back to a specific field in the evidence record.

## What The API Member Has To Add

The API member should create an endpoint that accepts or selects forensic case data, runs the anomaly module, and optionally sends the prompt to Ollama.

Suggested endpoint:

```text
POST /api/v1/anomaly/demo-report
```

Suggested request body:

```json
{
  "sample_index": 0,
  "model": "llama3.2",
  "use_ollama": true
}
```

Suggested response body:

```json
{
  "ollama_available": true,
  "ollama_model": "llama3.2",
  "ollama_error": null,
  "case_data": {},
  "anomalies": [],
  "deterministic_report": "...",
  "llm_report": "...",
  "prompt": "..."
}
```

The API should call local Ollama at:

```text
http://127.0.0.1:11434/api/generate
```

Suggested Ollama payload:

```json
{
  "model": "llama3.2",
  "prompt": "grounded forensic prompt here",
  "stream": false
}
```

The API should also handle timeout or connection failure. If Ollama is not running, the API should still return the deterministic report.

## What The Frontend Member Has To Add

The frontend member should add a small section inside the Assisted Review or AI Review page.

Required controls:

- sample selector
- Ollama model input
- Run LLM Anomaly Review button
- anomaly list output
- report output panel
- status badge showing READY, RUNNING, OLLAMA CONNECTED, FALLBACK REPORT, or API ERROR

Frontend flow:

1. User opens Assisted Review.
2. User selects a sample or evidence item.
3. User enters the Ollama model name.
4. User clicks Run LLM Anomaly Review.
5. Frontend calls the anomaly API endpoint.
6. Frontend displays detected anomalies and the generated report.

## Commands To Test This Module

Run from the backend folder:

```cmd
py -m pytest tests\test_anomaly_reporting.py -v
```

Expected result:

```text
5 passed
```

If the full project is ready:

```cmd
py -m pytest -v
```

## Ollama Local Setup Needed

Ollama must be installed and running locally.

Check installed models:

```cmd
ollama list
```

Run a model:

```cmd
ollama run llama3.2
```

The model name used in the website must match the model name shown by `ollama list`.

## What Data Is Used Right Now

Since real DVR/NVR disk images are not available yet, the module uses realistic synthetic forensic records.

This data is useful for development because it imitates the structure of actual forensic platform output. However, it is not enough for final model training or validation.

For the real version, the team will eventually need:

- forensic disk images or safe sample images
- parsed DVR/NVR metadata
- known-good hash records
- tampered or corrupted sample cases
- deleted footage recovery examples
- chain-of-custody logs
- timeline gap and overlap examples
- examiner-written report examples

## What Should Not Be Done

The LLM should not directly modify evidence.

The LLM should not invent missing facts.

The LLM should not decide legal conclusions by itself.

The LLM should not replace rule-based validation, hashing, manifest verification, or examiner review.

## Recommended Final Integration Design

Use this structure:

```text
Evidence API
  -> parser output
  -> integrity module
  -> anomaly_reporting.detect_anomalies()
  -> anomaly_reporting.format_anomaly_report()
  -> optional Ollama explanation
  -> frontend Assisted Review page
```

This makes the LLM feature useful, but still controlled and explainable.

## Current Status

The anomaly-reporting module is ready for local integration testing. It has unit tests and realistic synthetic examples. The API and frontend wiring should be done by the members responsible for backend routes and website UI.
