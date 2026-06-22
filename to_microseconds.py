#!/usr/bin/env python3
"""
Convert benchmark result CSVs from milliseconds to microseconds.
================================================================
Every column whose header ends in `_ms` (avg_ms, median_ms, stdev_ms) is
multiplied by 1000 and renamed to `_us`; all other columns (operation, family,
impl, iters, detail, note) are copied through untouched. The original file is
left as-is -- output goes to a new `<name>_us.csv`.

Pure standard library: runs on any Python 3, no virtualenv or dependencies.

Usage
-----
    python3 to_microseconds.py                       # benchmark_results.csv [+ puf_...]
    python3 to_microseconds.py results.csv           # a specific file
    python3 to_microseconds.py a.csv b.csv            # several files
    python3 to_microseconds.py -d 3 results.csv       # 3 decimal places (default 4)
    python3 to_microseconds.py -o out.csv results.csv # explicit output (one input)
"""

import os
import csv
import sys
import argparse

DEFAULT_NAMES = ["benchmark_results.csv", "puf_benchmark_results.csv"]
MS_SUFFIX = "_ms"
US_SUFFIX = "_us"


def convert_file(path, decimals, out_path=None):
    with open(path, newline="") as f:
        rows = list(csv.reader(f))
    if not rows:
        print(f"  [skip] {path}: empty file")
        return None

    header = rows[0]
    ms_cols = [i for i, h in enumerate(header) if h.endswith(MS_SUFFIX)]
    if not ms_cols:
        print(f"  [skip] {path}: no '*{MS_SUFFIX}' columns to convert")
        return None

    new_header = [h[:-len(MS_SUFFIX)] + US_SUFFIX if h.endswith(MS_SUFFIX) else h
                  for h in header]
    out_rows = [new_header]
    for row in rows[1:]:
        row = list(row)
        for i in ms_cols:
            try:
                row[i] = f"{float(row[i]) * 1000.0:.{decimals}f}"
            except (ValueError, IndexError):
                pass  # leave blanks / non-numeric cells unchanged
        out_rows.append(row)

    if out_path is None:
        base, ext = os.path.splitext(path)
        out_path = base + "_us" + (ext or ".csv")
    with open(out_path, "w", newline="") as f:
        csv.writer(f).writerows(out_rows)

    converted = ", ".join(header[i] + "->" + new_header[i] for i in ms_cols)
    print(f"  {path}  ->  {out_path}   ({len(out_rows) - 1} rows; {converted})")
    return out_path


def parse_args():
    p = argparse.ArgumentParser(
        description="Convert benchmark result CSV timing columns from ms to us.")
    p.add_argument("inputs", nargs="*",
                   help="CSV file(s). Default: benchmark_results.csv and "
                        "puf_benchmark_results.csv next to this script (if present).")
    p.add_argument("-d", "--decimals", type=int, default=4,
                   help="Decimal places in the microsecond output (default: 4).")
    p.add_argument("-o", "--out", default=None,
                   help="Explicit output path (only valid with a single input).")
    return p.parse_args()


def main():
    args = parse_args()
    here = os.path.dirname(os.path.abspath(__file__))

    if args.inputs:
        inputs = args.inputs
    else:
        inputs = [os.path.join(here, n) for n in DEFAULT_NAMES if os.path.exists(os.path.join(here, n))]
        if not inputs:
            sys.exit("No input given and no default result CSVs found. "
                     "Run a benchmark first, or pass a CSV path.")

    if args.out and len(inputs) != 1:
        sys.exit("-o/--out can only be used with exactly one input file.")

    print(f"Converting ms -> us ({args.decimals} dp):")
    n_ok = 0
    for path in inputs:
        if not os.path.exists(path):
            print(f"  [skip] {path}: not found")
            continue
        if convert_file(path, args.decimals, args.out):
            n_ok += 1
    print(f"Done: {n_ok} file(s) converted.")
    if n_ok == 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
