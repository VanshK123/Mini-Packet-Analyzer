#!/usr/bin/env python3
import argparse
import csv
import re
import subprocess
from pathlib import Path


THROUGHPUT_RE = re.compile(r"Throughput:\s+([0-9.]+)\s+pkt/s,\s+([0-9.]+)\s+MiB/s")


def run_once(binary: Path, packets: int) -> tuple[float, float]:
    result = subprocess.run(
        [str(binary.resolve()), "--synthetic", str(packets), "--top", "3"],
        text=True,
        capture_output=True,
        check=True,
    )
    match = THROUGHPUT_RE.search(result.stdout)
    if not match:
        raise RuntimeError(f"could not parse throughput output:\n{result.stdout}")
    return float(match.group(1)), float(match.group(2))


def main() -> int:
    parser = argparse.ArgumentParser(description="Run packet analyzer benchmarks")
    parser.add_argument("--binary", default="./packet-analyzer")
    parser.add_argument("--packets", nargs="+", type=int, default=[100000, 500000, 1000000])
    parser.add_argument("--csv", default="benchmark_results.csv")
    args = parser.parse_args()

    binary = Path(args.binary)
    rows = []
    for packets in args.packets:
        pps, mibps = run_once(binary, packets)
        rows.append({"packets": packets, "pps": pps, "mibps": mibps})
        print(f"{packets:>12} packets: {pps:>12.2f} pkt/s {mibps:>10.2f} MiB/s")

    with open(args.csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["packets", "pps", "mibps"])
        writer.writeheader()
        writer.writerows(rows)

    print(f"wrote {args.csv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
