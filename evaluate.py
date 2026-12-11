#!/usr/bin/env python3
"""Compare your labels with the expected answers.

Usage: python3 evaluate.py results.csv [sample_emails.csv]

Medium and High both count as "flagged".
  False alarm = a safe (expected Low) email that was flagged.
  Miss        = a suspicious (expected High) email that was labelled Low.
"""
import csv
import sys


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    results_path = sys.argv[1]
    expected_path = sys.argv[2] if len(sys.argv) > 2 else "sample_emails.csv"

    with open(results_path, newline="", encoding="utf-8") as f:
        results = {r["id"]: r for r in csv.DictReader(f)}
    with open(expected_path, newline="", encoding="utf-8") as f:
        expected = {r["id"]: r["expected"] for r in csv.DictReader(f)}

    exact, false_alarms, misses, problems = 0, [], [], []
    print(f"{'id':<6}{'expected':<10}{'got':<10}outcome")
    for eid, exp in expected.items():
        if eid not in results:
            problems.append(f"{eid} has no result")
            print(f"{eid:<6}{exp:<10}{'-':<10}MISSING")
            continue
        got = results[eid]["label"]
        if got == "High":
            n_reasons = len(results[eid].get("reasons", "").split(" | "))
            if n_reasons < 2:
                problems.append(f"{eid} is High with fewer than 2 reasons")
        if got == exp:
            exact += 1
            outcome = "correct"
        elif exp == "Low" and got in ("Medium", "High"):
            false_alarms.append(eid)
            outcome = "FALSE ALARM"
        elif exp == "High" and got == "Low":
            misses.append(eid)
            outcome = "MISS"
        else:
            outcome = f"label differs ({got})"
        print(f"{eid:<6}{exp:<10}{got:<10}{outcome}")

    total = len(expected)
    print(f"\nExact label matches: {exact}/{total}")
    print(f"False alarms: {false_alarms or 'none'}")
    print(f"Misses: {misses or 'none'}")
    if problems:
        print("Checks failed:", "; ".join(problems))
    else:
        print("Checks passed: every High has at least 2 reasons; all ids present.")


if __name__ == "__main__":
    main()
