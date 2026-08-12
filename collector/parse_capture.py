from __future__ import annotations

import argparse
import csv
import subprocess
from pathlib import Path


def tshark_rows(capture: Path, timestamp_field: str) -> list[list[str]]:
    if timestamp_field not in {"frame.time_delta", "frame.time_relative"}:
        raise ValueError("unsupported timestamp field")
    command = [
        "tshark",
        "-r",
        str(capture),
        "-Y",
        "ip",
        "-T",
        "fields",
        "-e",
        "ip.proto",
        "-e",
        "frame.len",
        "-e",
        timestamp_field,
        "-e",
        "ip.src",
        "-E",
        "separator=/t",
        "-E",
        "occurrence=f",
    ]
    output = subprocess.run(
        command, check=True, capture_output=True, text=True
    ).stdout.splitlines()
    return [line.split("\t") for line in output if line.strip()]


def parse_capture(
    capture: Path,
    output_csv: Path,
    *,
    collector_ips: set[str],
    timestamp_field: str,
) -> int:
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with output_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, delimiter=";", lineterminator="\n")
        writer.writerow(["protocol", "length", "relative_time", "direction"])
        for fields in tshark_rows(capture, timestamp_field):
            if len(fields) != 4 or not all(fields):
                continue
            ip_protocol, length, timestamp, source_ip = fields
            protocol = 1 if ip_protocol == "17" else 0
            direction = 1 if source_ip in collector_ips else 0
            writer.writerow([protocol, int(length), f"{float(timestamp):.9f}", direction])
            count += 1
    return count


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("capture", type=Path)
    parser.add_argument("output_csv", type=Path)
    parser.add_argument("--collector-ip", action="append", required=True)
    parser.add_argument(
        "--timestamp-field",
        choices=["frame.time_delta", "frame.time_relative"],
        default="frame.time_relative",
    )
    args = parser.parse_args()
    rows = parse_capture(
        args.capture,
        args.output_csv,
        collector_ips=set(args.collector_ip),
        timestamp_field=args.timestamp_field,
    )
    print(f"rows={rows}")
    return 0 if rows else 2


if __name__ == "__main__":
    raise SystemExit(main())
