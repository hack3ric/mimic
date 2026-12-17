#!/usr/bin/env python3
"""Recompute the two README tables from an existing benchmark directory."""
import argparse
import csv
import json
import math
from pathlib import Path
from statistics import median, quantiles

NAMES = {
    "direct": "Direct",
    "wg": "WireGuard",
    "udp2raw": "WireGuard + udp2raw (FakeTCP, --fix-gro)",
    "phantun": "WireGuard + Phantun",
    "mimic": "WireGuard + Mimic",
}


def cpu_usage(path):
    # Each file has two consecutive per-CPU snapshots. guest and guest_nice
    # are already included in user and nice time.
    rows = [line.split() for line in path.read_text().splitlines()]
    count = len(rows) // 2
    if not count or len(rows) % 2:
        raise ValueError("missing CPU samples")
    busy = []
    cpus = set()
    for before, after in zip(rows[:count], rows[count:]):
        if len(before) < 9 or len(after) < 9 or before[0] != after[0]:
            raise ValueError("inconsistent CPU samples")
        if before[0] in cpus or not before[0].startswith("cpu") or not before[0][3:].isdigit():
            raise ValueError("invalid CPU identifier")
        cpus.add(before[0])
        ticks = [int(y) - int(x) for x, y in zip(before[1:9], after[1:9])]
        if sum(ticks) <= 0:
            raise ValueError("empty measurement window")
        busy.append(sum(ticks[i] for i in (0, 1, 2, 5, 6)) / sum(ticks))
    return sum(busy), max(busy) * 100


def sample(raw, name):
    data = json.loads((raw / f"{name}.json").read_text())
    if "error" in data:
        raise ValueError(data["error"])
    bps = float(data["end"]["sum_received"]["bits_per_second"])
    if not math.isfinite(bps) or bps <= 0:
        raise ValueError("invalid throughput")
    return (bps / 1e6, *cpu_usage(raw / f"{name}-client.stat"),
            *cpu_usage(raw / f"{name}-server.stat"))


def summary(values):
    if len(values) == 1:
        return f"{values[0]:.2f}"
    low, _, high = quantiles(values, n=4, method="inclusive")
    return f"{median(values):.2f} [{low:.2f}–{high:.2f}]"


def report(run):
    config = dict(line.split("=", 1) for line in (run / "config.txt").read_text().splitlines())
    rate = config["rate"]
    scale = {"K": 1e3, "M": 1e6, "G": 1e9}
    target = int(rate.rstrip("KMG")) * scale.get(rate[-1], 1) / 1e6
    repeat = int(config["repeat"])
    failures = []
    lines = [f"IPv4 TCP, {config['duration']} s per run, {repeat} "
             + ("repetitions." if repeat > 1 else "repetition.")]
    if repeat > 1:
        lines.append("Values are medians with the 25th and 75th percentiles in brackets.")
    lines.append("")
    with (run / "results.csv").open("w", newline="") as output:
        csvout = csv.writer(output)
        csvout.writerow(["scenario", "round", "workload", "mtu", "recv_mbps", "send_cores",
                         "send_peak_pct", "recv_cores", "recv_peak_pct", "status"])
        for mode, title in [("speed", "Speed"), ("fixed", f"CPU usage at {rate}bit/s")]:
            lines.extend([f"### {title}", "",
                          "| Connection | MTU | Recv Mbps | Send cores | Send peak % | "
                          "Recv cores | Recv peak % | Valid | Below target |",
                          "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"])
            for scenario in config["scenarios"].split():
                mtu = config[f"mtu_{scenario}"]
                values = []
                shortfalls = 0
                for index in range(1, repeat + 1):
                    name = f"{scenario}-{index}-{mode}"
                    row = [scenario, index, mode, mtu]
                    try:
                        result = sample(run / "raw", name)
                    except (OSError, ValueError, KeyError, TypeError, OverflowError) as error:
                        failures.append(f"- {name}: {error}")
                        csvout.writerow(row + [""] * 5 + ["failed"])
                        continue
                    values.append(result)
                    low = mode == "fixed" and result[0] < target * .95
                    shortfalls += low
                    csvout.writerow([*row, *result, "below target" if low else "ok"])
                cells = [summary(column) for column in zip(*values)] if values else ["—"] * 5
                missed = str(shortfalls) if mode == "fixed" else "—"
                lines.append(f"| {NAMES[scenario]} | {mtu} | " + " | ".join(cells)
                             + f" | {len(values)}/{repeat} | {missed} |")
            lines.append("")
    lines.append("Below target counts runs receiving less than 95% of the requested rate.")
    if failures:
        lines[0:0] = ["**Incomplete run**", ""]
        lines.extend(["", "### Failed measurements", "", *failures])
    (run / "report.md").write_text("\n".join(lines) + "\n")
    return bool(failures)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    directory = parser.parse_args().run
    failed = report(directory)
    print(directory / "report.md")
    raise SystemExit(failed)
