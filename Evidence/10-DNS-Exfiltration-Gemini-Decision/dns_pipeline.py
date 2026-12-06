#!/usr/bin/env python3
"""
OPNsense DNS Exfiltration Sieve & Real-Time Containment Pipeline
================================================================
Monitors Suricata v3 EVE DNS telemetry from a volatile RAM-disk, calculates
Shannon entropy and label length, filters out benign infrastructure patterns
(such as hyphenated compound hostnames), and arbitrates high-risk anomalies
with the Gemini Decisions API before applying dynamic Unbound sinkholes.
"""

import argparse
import json
import math
import multiprocessing as mp
import os
import subprocess
import sys
import time
from collections import Counter, OrderedDict
from datetime import datetime, timezone
import requests


# =====================================================================
# IN-MEMORY DEDUPLICATION (TTL)
# =====================================================================
class ApexDebounceCache:
    """Pre-queue debounce cache in the Sieve to drop burst queries for the same apex."""
    def __init__(self, ttl_seconds: float = 30.0, max_size: int = 1000):
        self.ttl = ttl_seconds
        self.max_size = max_size
        self.cache = OrderedDict()

    def should_suppress(self, apex: str) -> bool:
        now = time.monotonic()
        if apex in self.cache:
            if now - self.cache[apex] < self.ttl:
                return True
            del self.cache[apex]

        self.cache[apex] = now
        self.cache.move_to_end(apex)

        if len(self.cache) > self.max_size:
            self.cache.popitem(last=False)
        return False


# =====================================================================
# FAST MATH
# =====================================================================
def shannon_entropy(data: str) -> float:
    """Computes the Shannon entropy H(X) in bits per character."""
    length = len(data)
    if length == 0:
        return 0.0
    counts = Counter(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# =====================================================================
# SURICATA V3 INGESTION (REQUESTS ONLY)
# =====================================================================
def extract_dns_requests(event: dict):
    """
    Extracts outbound DNS requests only. Bypasses responses to conserve I/O.
    Supports Suricata v3 (nested queries array) and legacy flat schemas.
    """
    if event.get("event_type") != "dns":
        return []

    dns_info = event.get("dns", {})
    msg_type = dns_info.get("type", "").lower()

    # Filter strictly for outbound requests/queries
    if msg_type not in ("request", "query"):
        return []

    client_ip = event.get("src_ip", "0.0.0.0")
    results = []

    # Suricata v3: queries list
    if "queries" in dns_info and isinstance(dns_info["queries"], list):
        for q in dns_info["queries"]:
            rrname = q.get("rrname", "").rstrip(".")
            rrtype = q.get("rrtype", "A").upper()
            if rrname:
                results.append((rrname, rrtype, client_ip))

    # Legacy flat schema fallback
    elif "rrname" in dns_info:
        rrname = dns_info.get("rrname", "").rstrip(".")
        rrtype = dns_info.get("rrtype", "A").upper()
        if rrname:
            results.append((rrname, rrtype, client_ip))

    return results


# =====================================================================
# AUDIT LOGGING
# =====================================================================
def log_audit_trail(audit_file: str, qname: str, rrtype: str, label: str,
                    entropy: float, prob: float, apex: str, client_ip: str,
                    dry_run: bool, model: str):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "SIMULATED_SINKHOLE" if dry_run else "SINKHOLE_APPLIED",
        "client_ip": client_ip,
        "apex_domain": apex,
        "trigger_qname": qname,
        "rrtype": rrtype,
        "trigger_label": label,
        "heuristics": {
            "label_length": len(label),
            "shannon_entropy": round(entropy, 4)
        },
        "arbiter": {
            "mode": "dry_run" if dry_run else "gemini_decisions_api",
            "model": model,
            "decision": "is_dns_exfil",
            "probability": prob
        },
        "containment": {
            "mechanism": "unbound-control local_zone redirect",
            "sinkhole_target": "0.0.0.0"
        }
    }
    try:
        with open(audit_file, "a") as f:
            f.write(json.dumps(record) + "\n")
        print(f"[AUDIT] Committed forensic evidence entry to {audit_file}")
    except Exception as e:
        print(f"[AUDIT ERROR] Could not write to {audit_file}: {e}")


# =====================================================================
# UNBOUND CONTROL HELPER
# =====================================================================
def check_unbound_error(err_str: str):
    """Outputs targeted diagnostic advice if Unbound Remote Control is disabled or misconfigured."""
    if "Connection refused" in err_str or "control-enable is 'no'" in err_str or "No such file" in err_str:
        print("\n" + "!" * 70)
        print("[UNBOUND CONFIG ERROR] Remote control socket or interface error!")
        print("Verify the following on OPNsense:")
        print("  1. Verify /var/run/unbound.ctl exists and is owned by unbound:unbound.")
        print("  2. Ensure /var/unbound/unbound.conf contains 'control-enable: yes'.")
        print("  3. Run: unbound-control -c /var/unbound/unbound.conf status")
        print("!" * 70 + "\n")


# =====================================================================
# PROCESS 2: THE ARBITER (Model + Containment)
# =====================================================================
def arbiter_worker(flagged_queue: mp.Queue, args):
    print("[ARBITER INIT] Process 2 online.")
    quarantined_zones = set()

    # Reconcile already quarantined zones from Unbound on startup
    if not args.dry_run and not args.no_contain:
        try:
            res = subprocess.run(["unbound-control", "list_local_zones"], capture_output=True, text=True, timeout=3)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    if "redirect" in line:
                        quarantined_zones.add(line.split()[0].rstrip("."))
                print(f"[ARBITER INIT] Reconciled {len(quarantined_zones)} active quarantined zones from Unbound.")
            else:
                print(f"[ARBITER WARN] unbound-control list_local_zones returned exit code {res.returncode}: {res.stderr}")
                check_unbound_error(res.stderr)
        except FileNotFoundError:
            print("[ARBITER WARN] 'unbound-control' binary not found. Running in containment-disabled mode.")
        except Exception as e:
            print(f"[ARBITER WARN] Unbound check skipped: {e}")
            check_unbound_error(str(e))

    session = requests.Session()
    session.headers.update({
        "x-goog-api-key": args.api_key,
        "Content-Type": "application/json"
    })

    while True:
        item = flagged_queue.get()
        if item is None:
            print("[ARBITER] Shutdown sentinel received. Exiting.")
            break

        qname, rrtype, label, entropy, client_ip, apex = item

        print(f"\n[ARBITER POP] Received Anomaly -> {qname}")
        print(f"  ├── Client IP:    {client_ip}")
        print(f"  ├── RRType:       {rrtype}")
        print(f"  ├── Left Label:   {label}")
        print(f"  ├── Entropy:      {entropy:.4f}")
        print(f"  └── Apex Domain:  {apex}")

        if apex in quarantined_zones:
            print(f"[ARBITER DEDUP] Apex *.{apex} is already sinkholed. Dropping queued frame.")
            continue

        noul_prob = 0.0

        # --- PATH A: DRY RUN MODE ---
        if args.dry_run:
            base_prob = 0.97 if rrtype == "TXT" else 0.88
            min_expected = args.txt_min_entropy if rrtype == "TXT" else args.min_entropy
            noul_prob = base_prob if entropy >= min_expected else 0.40
            print("[ARBITER DRY-RUN] Bypassing Gemini Decisions API.")
            print(
                f"[ARBITER VERDICT] Latency: 0.0ms | "
                f"P(Exfil): {noul_prob:.4f} (Threshold: {args.threshold}) | "
                f"Tokens: [P:0 C:0 T:0 (Simulated)]"
            )

        # --- PATH B: LIVE MODEL ARBITRATION ---
        else:
            context_text = (
                f"Full Query Name: {qname}\n"
                f"Record Type: {rrtype}\n"
                f"Apex Domain: {apex}\n"
                f"Subdomain Label: {label}\n"
                f"Label Length: {len(label)} characters\n"
                f"Shannon Entropy: {entropy:.4f} bits/char\n"
                f"Client Source IP: {client_ip}\n"
                f"Hyphen Count: {label.count('-')}\n"
                f"Evaluation Context: Outbound query flagged by edge network inspection. "
                f"Record type is {rrtype}. High-entropy or chunked Base32/Base64/Hex labels on non-standard apexes "
                f"indicate covert tunneling (e.g., dnscat2, iodine, Cobalt Strike, or raw exfiltration staged in TXT/A records)."
            )

            payload = {
                "model": args.model,
                "input": context_text,
                "questions": {
                    "is_dns_exfil": {
                        "type": "noul",
                        "instructions": (
                            "Determine whether this DNS query represents unauthorized data exfiltration, "
                            "covert DNS tunneling, or command-and-control (C2) communication. "
                            "True if the label contains high-entropy Base64/Base32/Hex fragments, chunked data payloads, "
                            "random cryptographic staging blobs, or tunneling protocols (such as dnscat2 or iodine) "
                            "embedded in TXT, A, or AAAA queries targeted at an unusual or suspicious external apex. "
                            "False if the query is legitimate host infrastructure, a standard human-readable subdomain, "
                            "a CDN/cloud load-balancer name, or an RFC-standard verification lookup "
                            "(such as SPF, DKIM, DMARC, or TLS ACME challenges)."
                        ),
                    }
                }
            }

            try:
                t0 = time.perf_counter()
                resp = session.post(args.api_url, json=payload, timeout=5)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                if not resp.ok:
                    print(f"[ARBITER ERROR] HTTP {resp.status_code}: {resp.text}")
                    continue

                decision_data = resp.json()
                noul_prob = decision_data.get("answers", {}).get("is_dns_exfil", {}).get("noul", 0.0)

                usage = decision_data.get("usage", {})
                prompt_tokens = usage.get("total_input_tokens", 0)
                completion_tokens = usage.get("total_output_tokens", 0)
                total_tokens = usage.get("total_tokens", 0)

                print(
                    f"[ARBITER VERDICT] Latency: {elapsed_ms:.1f}ms | "
                    f"P(Exfil): {noul_prob:.4f} (Threshold: {args.threshold}) | "
                    f"Tokens: [P:{prompt_tokens} C:{completion_tokens} T:{total_tokens}]"
                )

            except Exception as e:
                print(f"[ARBITER ERROR] Inference failed: {e}")
                continue

        # --- CONTAINMENT EXECUTION ---
        if noul_prob >= args.threshold:
            print(f"\n[!] HIGH-CONFIDENCE EXFILTRATION DETECTED: Containment triggered for *.{apex}")
            quarantined_zones.add(apex)

            if args.no_contain:
                print("[CONTAINMENT SKIP] --no-contain active. Unbound commands skipped.")
            else:
                try:
                    cmd1 = ["unbound-control", "local_zone", apex, "redirect"]
                    cmd2 = ["unbound-control", "local_data", f"{apex} 3600 A 0.0.0.0"]
                    cmd3 = ["unbound-control", "flush_zone", apex]

                    print(f"[CONTAINMENT] Executing: {' '.join(cmd1)}")
                    subprocess.run(cmd1, check=True, capture_output=True, text=True)

                    print(f"[CONTAINMENT] Executing: {' '.join(cmd2)}")
                    subprocess.run(cmd2, check=True, capture_output=True, text=True)

                    print(f"[CONTAINMENT] Executing: {' '.join(cmd3)}")
                    subprocess.run(cmd3, check=True, capture_output=True, text=True)

                    print(f"[✓] ACTIVE SINKHOLE: *.{apex} -> 0.0.0.0 (Cache Cleared)")
                except subprocess.CalledProcessError as cpe:
                    print(f"[CONTAINMENT ERROR] unbound-control command failed: {cpe.stderr or cpe}")
                    check_unbound_error(cpe.stderr if cpe.stderr else str(cpe))
                except Exception as e:
                    print(f"[CONTAINMENT ERROR] Failed executing unbound-control: {e}")
                    check_unbound_error(str(e))

            log_audit_trail(
                args.audit_file, qname, rrtype, label, entropy,
                noul_prob, apex, client_ip, args.dry_run, args.model
            )
        else:
            print(f"[ARBITER PASS] P(Exfil) {noul_prob:.4f} below threshold {args.threshold}. No containment applied.")


# =====================================================================
# PROCESS 1: THE SIEVE (Suricata Reader + Fast Math)
# =====================================================================
def sieve_worker(flagged_queue: mp.Queue, args):
    print(f"[SIEVE INIT] Process 1 online. Monitoring {args.eve_path}...")
    debounce_cache = ApexDebounceCache(ttl_seconds=args.debounce_ttl)

    while not os.path.exists(args.eve_path):
        print(f"[SIEVE WAIT] File {args.eve_path} not found. Waiting...")
        time.sleep(1.0)

    with open(args.eve_path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        print(f"[SIEVE READY] Attached to {args.eve_path}. Processing live telemetry...")

        while True:
            line = f.readline()
            if not line:
                time.sleep(0.01)
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            extracted = extract_dns_requests(event)
            if not extracted:
                continue

            for qname, rrtype, client_ip in extracted:
                labels = qname.split(".")

                # Minimum structure check: must have a subdomain (sub.domain.tld)
                if len(labels) < 3:
                    if args.verbose:
                        print(f"[SIEVE SKIP] Apex query without subdomain: {qname}")
                    continue

                label = labels[0]

                # Protocol bypass: RFC underscore lookups (DKIM, DMARC, ACME)
                if label.startswith("_") or "_domainkey" in qname or "domainkey." in qname:
                    if args.verbose:
                        print(f"[SIEVE BYPASS] Known metadata/protocol prefix: {qname}")
                    continue

                # Hyphen check: bypass legitimate compound infrastructure hostnames (e.g., sfmc-amcs-prod-wus3-0-handler)
                hyphen_count = label.count("-")
                if args.max_hyphens > 0 and hyphen_count >= args.max_hyphens:
                    if args.verbose:
                        print(f"[SIEVE BYPASS] Hyphenated compound hostname ({hyphen_count} hyphens >= {args.max_hyphens}): {qname}")
                    continue

                label_len = len(label)
                entropy = shannon_entropy(label)

                # Differentiated thresholds: TXT tunneling vs standard (A/AAAA)
                if rrtype == "TXT":
                    min_len = args.txt_min_len
                    min_ent = args.txt_min_entropy
                else:
                    min_len = args.min_len
                    min_ent = args.min_entropy

                pass_len = label_len >= min_len
                pass_ent = entropy >= min_ent

                if args.verbose or (pass_len and pass_ent):
                    status = "FLAGGED" if (pass_len and pass_ent) else "CLEAN"
                    print(
                        f"[SIEVE EVAL] [{status}] QNAME: {qname:<40} | "
                        f"Type: {rrtype:<4} | "
                        f"Len: {label_len:2d} (min {min_len}: {'PASS' if pass_len else 'FAIL'}) | "
                        f"H: {entropy:.3f} (min {min_ent:.2f}: {'PASS' if pass_ent else 'FAIL'})"
                    )

                if pass_len and pass_ent:
                    apex = ".".join(labels[-2:]) if len(labels) >= 2 else qname

                    # Sieve-level debounce check
                    if debounce_cache.should_suppress(apex):
                        if args.verbose:
                            print(f"[SIEVE DEBOUNCE] Dropping burst query for in-flight apex: *.{apex}")
                        continue

                    print(f"[SIEVE ENQUEUE] Push to Arbiter: {qname} (Apex: {apex})")
                    flagged_queue.put((qname, rrtype, label, entropy, client_ip, apex))


# =====================================================================
# CLI ARGUMENT PARSER & SUPERVISOR
# =====================================================================
def main():
    parser = argparse.ArgumentParser(
        description="OPNsense DNS Exfiltration Sieve & Real-Time Sinkhole Pipeline"
    )
    # Operational Modes
    parser.add_argument("--dry-run", action="store_true",
                        help="Simulate model arbitration without spending API credits.")
    parser.add_argument("--no-contain", action="store_true",
                        help="Disable Unbound local_zone injection commands (log only).")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Print every evaluated DNS request, including benign queries.")

    # Paths and API configuration
    parser.add_argument("--eve-path", default="/tmp/ramdisk/eve-dns.json",
                        help="Path to Suricata RAM-disk JSON output file.")
    parser.add_argument("--audit-file", default="/var/log/sinkhole_audit.log",
                        help="Path to write forensic JSON evidence entries.")
    parser.add_argument("--api-url", default="https://generativelanguage.googleapis.com/v1beta/decisions",
                        help="Gemini Decisions API endpoint.")
    parser.add_argument("--model", default="gemini-decision-1",
                        help="Decision model identifier. Default: gemini-decision-1.")
    parser.add_argument("--api-key", default=os.getenv("GEMINI_API_KEY", ""),
                        help="Gemini API Key (or set GEMINI_API_KEY env var).")

    # Tuned Detection Gates
    parser.add_argument("--min-len", type=int, default=20,
                        help="Minimum label length for standard queries (A/AAAA). Default: 20.")
    parser.add_argument("--min-entropy", type=float, default=4.15,
                        help="Minimum Shannon entropy for standard queries (A/AAAA). Default: 4.15.")
    parser.add_argument("--txt-min-len", type=int, default=16,
                        help="Minimum label length for TXT record queries. Default: 16.")
    parser.add_argument("--txt-min-entropy", type=float, default=3.80,
                        help="Minimum Shannon entropy for TXT record queries. Default: 3.80.")
    parser.add_argument("--max-hyphens", type=int, default=2,
                        help="Bypass labels with this many or more hyphens (compound hostnames). Set to 0 to disable. Default: 2.")
    parser.add_argument("--threshold", type=float, default=0.75,
                        help="Probability threshold to execute containment (0.00 to 1.00). Default: 0.75.")
    parser.add_argument("--debounce-ttl", type=float, default=30.0,
                        help="Seconds to suppress duplicate alerts for the same apex zone. Default: 30.0.")

    args = parser.parse_args()

    if not args.dry_run and not args.api_key:
        print("[!] ERROR: Live mode requires an API key. Pass --api-key or set GEMINI_API_KEY, or run with --dry-run.")
        sys.exit(1)

    print("=" * 70)
    print("DNS EXFILTRATION SIEVE & ARBITER PIPELINE")
    print("=" * 70)
    print(f" Mode:            {'DRY RUN (Simulated)' if args.dry_run else 'LIVE PRODUCTION'}")
    print(f" Containment:     {'DISABLED (--no-contain)' if args.no_contain else 'ENABLED (unbound-control)'}")
    print(f" Verbose Logs:    {'ENABLED' if args.verbose else 'ANOMALIES ONLY'}")
    print(f" Telemetry Source: {args.eve_path}")
    print(f" Decision Model:   {args.model}")
    print(f" Standard Gates:   Len >= {args.min_len}, Entropy >= {args.min_entropy:.2f}")
    print(f" TXT Gates:        Len >= {args.txt_min_len}, Entropy >= {args.txt_min_entropy:.2f}")
    print(f" Hyphen Bypass:    label.count('-') >= {args.max_hyphens} ({'Enabled' if args.max_hyphens > 0 else 'Disabled'})")
    print(f" Model Threshold:  P >= {args.threshold}")
    print(f" Debounce TTL:     {args.debounce_ttl}s")
    print("=" * 70)

    outlier_queue = mp.Queue(maxsize=500)

    p_arbiter = mp.Process(target=arbiter_worker, args=(outlier_queue, args), daemon=True)
    p_sieve = mp.Process(target=sieve_worker, args=(outlier_queue, args), daemon=True)

    p_arbiter.start()
    p_sieve.start()

    try:
        p_sieve.join()
        p_arbiter.join()
    except KeyboardInterrupt:
        print("\n[*] Stopping pipeline...")
        outlier_queue.put(None)
        p_sieve.terminate()
        p_arbiter.terminate()
        print("[*] Pipeline shutdown complete.")


if __name__ == "__main__":
    main()
