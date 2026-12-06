# OPNsense DNS Exfiltration Arbiter: Gemini Decisions API Integration

## Executive Summary
This directory documents the migration and empirical calibration of the OPNsense DNS Exfiltration Sieve & Arbiter pipeline ([dns_pipeline.py](./dns_pipeline.py)) from OpenRouter (`inception/mercury-decide:free`) to Google's **Gemini Decisions API** (`gemini-decision-1`). Building on the `tmpfs` Suricata EVE tap and `0.0.0.0` Unbound sinkhole architecture established in Modules 08 and 09, this update replaces generative/OpenRouter inference with a dedicated, zero-output-token decision endpoint that returns calibrated probabilities directly in a single forward pass.

---

## 1. Test Metadata
* **Edge Firewall Node:** OPNsense Appliance (`OPNsense.internal`, FreeBSD `15.1-RELEASE-p4`)
* **Gateway / Management IPs:** `192.168.20.1` (`OPT2` Gateway) / `192.168.56.104` (`OPT1` Management)
* **Pipeline Script:** [dns_pipeline.py](./dns_pipeline.py)
* **Telemetry Source:** Suricata v3 EVE DNS Engine (`/tmp/ramdisk/eve-dns.json`, request-only extraction)
* **Arbitration Endpoint:** `https://generativelanguage.googleapis.com/v1beta/decisions`
* **Arbitration Model:** `gemini-decision-1`
* **Decision Question Type:** `noul` (Binary Yes/No probability + confidence)
* **Default Decision Threshold:** `P(Exfil) >= 0.75` (configurable via `--threshold`)
* **Containment Target:** `0.0.0.0` (`unbound-control local_zone redirect` + `flush_zone`)

---

## 2. Evidence Chain of Custody

| Step | Source System | Evidence / Artifact | Key Findings |
|---|---|---|---|
| **01. Pipeline Implementation** | Repository | [dns_pipeline.py](./dns_pipeline.py) | Migrated Arbiter to `v1beta/decisions` (`x-goog-api-key`), folded criteria into `instructions`, parsed `usage`, and aligned `log_audit_trail` to `0.0.0.0`. |
| **02. Live Pipeline Sinkhole Execution** | `OPNsense.internal` | [sinkhole-audit.log](./sinkhole-audit.log) | Scored `Q09ORklERU5USUFMCSBWVJPTEw.intruder.internal` (`AAAA`, `H = 4.2868`) at `P(Exfil) = 0.9585` (`SINKHOLE_APPLIED`, target `0.0.0.0`). |
| **03. Multi-Case Arbiter Calibration** | `OPNsense.internal` | [arbiter-calibration-test.txt](./arbiter-calibration-test.txt) | Evaluated random `TXT` (`0.9083`), Base64 plaintext `TXT` (`0.9498`), and benign Azure Traffic Manager `A` (`0.0248`) with `0` output tokens. |
| **04. Unbound Active Sinkhole Table** | `OPNsense.internal` | [unbound-table-inspection.txt](./unbound-table-inspection.txt) | Confirmed active wildcard containment entry `intruder.internal. 3600 IN A 0.0.0.0` in resolver memory. |

---

## 3. Deep-Dive Analysis: Gemini Decisions API & Calibration

### Pipeline Architecture
```text
[ /tmp/ramdisk/eve-dns.json ] (Suricata v3 EVE DNS Stream)
               │
               ▼
[ Process 1: Sieve ] ──► Filters requests, strips _dmarc/_domainkey, drops >=2 hyphens
               │         Checks Len/Entropy gates + 30s TTL ApexDebounceCache
               ▼
[ Process 2: Arbiter ] ──► POST https://generativelanguage.googleapis.com/v1beta/decisions
               │           Model: gemini-decision-1 (Single forward pass, 0 output tokens)
               │
               ├── P(Exfil) >= 0.75 ──► unbound-control local_zone <apex> redirect (0.0.0.0)
               │                        + flush_zone + JSONL entry (/var/log/sinkhole_audit.log)
               └── P(Exfil) <  0.75 ──► Pass (No containment applied)
```

### Module 08 vs. Module 10 Comparison

| Component | Module 08 (OpenRouter) | Module 10 (Gemini Decisions API) |
|---|---|---|
| **Endpoint** | `https://openrouter.ai/api/v1` | `https://generativelanguage.googleapis.com/v1beta/decisions` |
| **Authentication** | `Authorization: Bearer <OPENROUTER_API_KEY>` | `x-goog-api-key: <GEMINI_API_KEY>` |
| **Model** | `inception/mercury-decide:free` | `gemini-decision-1` |
| **Output Tokens** | Generative / provider-wrapped | `total_output_tokens: 0` (single forward pass) |
| **Audit Sinkhole Target** | Hardcoded `127.0.0.1` in `log_audit_trail` | Aligned to `0.0.0.0` matching `unbound-control` |

### Why `gemini-decision-1` Fits Edge DNS Arbitration
* **Zero Output Tokens (`total_output_tokens: 0`):** Evaluates the DNS telemetry in a single forward pass and returns calibrated `noul` and `confidence` scores directly—eliminating JSON parsing failures and output-token overhead.
* **Parallel Multi-Question Support:** A single API call can evaluate up to 1,000 typed questions (`noul`, `choice`, `score`) against the same `input` context (for example, classifying vector type via `choice` or severity tier via `score` alongside `is_dns_exfil`).
* **Calibrated Probabilities for Tiered Containment:** Continuous `0.0`–`1.0` scores allow separating automated transport sinkholing (Unbound `0.0.0.0` redirect) from high-confidence host isolation (`pfctl` quarantine in Module 09).

### Empirical 3-Case Calibration (`OPNsense.internal`)
Running the `dns_pipeline.py` prompt and `Evaluation Context` directly from `OPNsense.internal` against three representative queries demonstrated strong separation between exfiltration payloads and benign cloud infrastructure:

| Query | Type | Entropy | `noul` (`P(Exfil)`) | `confidence` | Latency | Tokens (In / Out) | Verdict |
|---|---|---|---|---|---|---|---|
| `GirQUXElwOVu4MLVRKHCMXzt72BFHahj.intruder.internal` | `TXT` | `4.7500` | **`0.9083`** | `0.9083` | `537.1 ms` | `407 / 0` | **Sinkholed** |
| `VGhpcyBpcyBhIHRlc3QgZXhmaWwgdHh0.intruder.internal` | `TXT` | `4.2889` | **`0.9498`** | `0.9498` | `274.2 ms` | `405 / 0` | **Sinkholed** |
| `amcs-prod-global-handler.trafficmanager.net` | `A` | `3.7000` | **`0.0248`** | `0.9752` | `250.7 ms` | `382 / 0` | **Passed** |

* **Base64 Plaintext Detection:** `VGhpcyBpcyBhIHRlc3QgZXhmaWwgdHh0` decodes to `"This is a test exfil txt"`. Rather than letting Base64-encoded plaintext bypass inspection, `gemini-decision-1` scored it at `0.9498` (`>= 0.75`), closing that false-negative vector.
* **Benign Cloud Separation:** Even without the Sieve's hyphen bypass (`>= 2` hyphens), the Arbiter rejected `amcs-prod-global-handler.trafficmanager.net` with `97.52%` confidence (`0.0248`).

### Live Audit Trail Entry (`/var/log/sinkhole_audit.log`)
```json
{
  "timestamp": "2026-12-06T22:41:37.837395+00:00",
  "action": "SINKHOLE_APPLIED",
  "client_ip": "192.168.20.75",
  "apex_domain": "intruder.internal",
  "trigger_qname": "Q09ORklERU5USUFMCSBWVJPTEw.intruder.internal",
  "rrtype": "AAAA",
  "trigger_label": "Q09ORklERU5USUFMCSBWVJPTEw",
  "heuristics": {
    "label_length": 26,
    "shannon_entropy": 4.2868
  },
  "arbiter": {
    "mode": "gemini_decisions_api",
    "model": "gemini-decision-1",
    "decision": "is_dns_exfil",
    "probability": 0.9584574697973524
  },
  "containment": {
    "mechanism": "unbound-control local_zone redirect",
    "sinkhole_target": "0.0.0.0"
  }
}
```

---

## 4. Test Harness & Reproduction Commands

```bash
# 1. Dry-run verification (no API calls or Unbound changes)
python3 dns_pipeline.py -v --dry-run --no-contain

# 2. Live production mode (reads GEMINI_API_KEY from environment)
python3 dns_pipeline.py -v
```

---

## 5. Operational Considerations & Troubleshooting Runbook

### `HTTP 400 Bad Request` on `type: "noul"`
* **Symptom:** `Inference failed: 400 Client Error: Bad Request for url: https://generativelanguage.googleapis.com/v1beta/decisions`.
* **Root Cause:** The `noul` question type only accepts `"instructions"`; passing a `"criteria": {"true": ..., "false": ...}` object (valid for `"choice"`) triggers schema validation `400`. Additionally, `resp.raise_for_status()` hides Google's JSON validation message.
* **Remediation:** Fold True/False criteria directly into `"instructions"` and log `resp.text` whenever `not resp.ok`.

### `Evaluation Context` Sensitivity (`0.7225` vs. `0.9083`)
* **Behavior:** Without the `Evaluation Context:` line in `input`, `gemini-decision-1` scored `GirQUXElwOVu4MLVRKHCMXzt72BFHahj.intruder.internal` at `0.7225` (just under the `0.75` threshold). Including the edge-inspection framing raised the score to `0.9083` while keeping benign `trafficmanager.net` at `0.0248`.
* **Guidance:** Keep the `Evaluation Context:` framing intact in `dns_pipeline.py` rather than lowering `--threshold` below `0.75`.

### Response Schema (`usage` vs. `usageMetadata`)
* **Behavior:** The REST `v1beta/decisions` endpoint returns token metrics under `usage` (`total_input_tokens`, `total_output_tokens`, `total_tokens`), not `usageMetadata`. `dns_pipeline.py` parses `usage` directly.

### Secret Hygiene on OPNsense
* **Guidance:** Avoid passing `--api-key` on the command line (which persists in shell history and `ps` output). Store `GEMINI_API_KEY` in a `chmod 600` environment file (e.g., `/root/.env`) or `rc.d` environment configuration and rotate lab keys after testing.
