"""
Usage:
    python -m analysis_engine.cli scan <path-or-repo> [--json out.json]

Prints a human-readable crypto inventory sorted by severity (highest first),
optionally dumping the full structured result as JSON for downstream stages
(risk scoring refinement, patch-generation agent input).
"""

import argparse
import json
import sys

from analysis_engine.crypto_scanner import scan_paths


def main():
    parser = argparse.ArgumentParser(description="PQC Sentinel — crypto inventory scanner")
    parser.add_argument("command", choices=["scan"])
    parser.add_argument("path", nargs="+", help="File(s) or directory to scan")
    parser.add_argument("--json", help="Write full structured results to this JSON file")
    args = parser.parse_args()

    result = scan_paths(args.path)
    findings = sorted(result.findings, key=lambda f: f.severity, reverse=True)

    if not findings:
        print("No classical-crypto usage detected.")
        return

    print(f"{'SEV':<4} {'ALGO':<8} {'CATEGORY':<12} {'FILE:LINE':<40} CALL")
    print("-" * 100)
    for f in findings:
        loc = f"{f.file}:{f.line}"
        print(f"{f.severity:<4} {f.algorithm.value:<8} {f.category.value:<12} {loc:<40} {f.qualified_call}")

    print(f"\n{len(findings)} finding(s) across {len({f.file for f in findings})} file(s).")

    if args.json:
        with open(args.json, "w") as fh:
            json.dump(result.to_dict(), fh, indent=2)
        print(f"Full inventory written to {args.json}")


if __name__ == "__main__":
    sys.exit(main())
