from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from .parse_capture import parse_capture

LIVE_CONFIRMATION = "YES"


@dataclass(frozen=True)
class Target:
    label_id: str
    url: str


def load_targets(path: Path) -> list[Target]:
    targets = []
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(maxsplit=1)
        if len(parts) != 2:
            raise ValueError(f"{path}:{line_number}: expected LABEL_ID URL")
        label_id, url = parts
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError(f"{path}:{line_number}: only explicit https URLs are allowed")
        if not label_id.replace("_", "").replace("-", "").isalnum():
            raise ValueError(f"{path}:{line_number}: unsafe label id")
        targets.append(Target(label_id=label_id, url=url))
    return targets


def validate_config(config: dict, targets: list[Target]) -> None:
    tab_count = int(config["tab_count"])
    max_targets = int(config.get("max_targets", 5))
    if not 2 <= tab_count <= 5:
        raise ValueError("tab_count must be between 2 and 5")
    if tab_count != len(targets):
        raise ValueError("targets count must exactly match tab_count")
    if len(targets) > max_targets or max_targets > 5:
        raise ValueError("collector refuses more than five targets")
    if config["opening_strategy"] not in {"fixed", "dynamic"}:
        raise ValueError("opening_strategy must be fixed or dynamic")
    if int(config["capture_seconds"]) > 90:
        raise ValueError("capture_seconds exceeds the safety cap")
    if config["timestamp_field"] not in {
        "frame.time_delta",
        "frame.time_relative",
    }:
        raise ValueError("unsupported timestamp_field")


def dry_run_plan(config: dict, targets: list[Target]) -> dict:
    return {
        "mode": "dry_run",
        "network_visits": 0,
        "tab_count": config["tab_count"],
        "labels": [target.label_id for target in targets],
        "opening_strategy": config["opening_strategy"],
        "capture_seconds": config["capture_seconds"],
        "temporary_capture_retained": bool(config["keep_temporary_capture"]),
        "timestamp_field": config["timestamp_field"],
    }


def host_ips() -> set[str]:
    addresses = set()
    for address in socket.getaddrinfo(socket.gethostname(), None):
        candidate = address[4][0]
        if ":" not in candidate:
            addresses.add(candidate)
    return addresses


def live_collect(config: dict, targets: list[Target]) -> Path:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options

    if os.environ.get("DOQ_MULTITAB_ALLOW_LIVE") != LIVE_CONFIRMATION:
        raise PermissionError(
            "set DOQ_MULTITAB_ALLOW_LIVE=YES only after target authorization"
        )
    if "SSLKEYLOGFILE" in os.environ:
        raise PermissionError("SSLKEYLOGFILE must be unset; TLS secrets are prohibited")

    output_dir = Path(config["output_directory"]).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    label_group = "_".join(target.label_id for target in targets)
    output_csv = output_dir / f"{label_group}_{run_id}.csv"

    with tempfile.TemporaryDirectory(prefix="doq_multitab_") as temp:
        work = Path(temp)
        capture = work / "capture.pcap"
        dnsproxy = subprocess.Popen(
            [
                "dnsproxy",
                "-l",
                "127.0.0.1",
                "-p",
                "53",
                "-u",
                str(config["doq_upstream"]),
            ]
        )
        tshark = subprocess.Popen(
            [
                "tshark",
                "-i",
                "any",
                "-f",
                str(config["capture_filter"]),
                "-w",
                str(capture),
            ]
        )
        driver = None
        resolv = Path("/etc/resolv.conf")
        original_resolv = resolv.read_bytes()
        try:
            resolv.write_text("nameserver 127.0.0.1\n", encoding="ascii")
            time.sleep(1)
            options = Options()
            options.add_argument("--headless=new")
            options.add_argument("--no-sandbox")
            options.add_argument("--disable-dev-shm-usage")
            options.add_argument(f"--user-data-dir={work / 'chrome-profile'}")
            driver = webdriver.Chrome(options=options)
            rng = random.Random(int(config["random_seed"]))
            for index, target in enumerate(targets):
                if index:
                    driver.switch_to.new_window("tab")
                    if config["opening_strategy"] == "dynamic":
                        delay = rng.uniform(
                            float(config["dynamic_delay_min_seconds"]),
                            float(config["dynamic_delay_max_seconds"]),
                        )
                    else:
                        delay = float(config["fixed_delay_seconds"])
                    time.sleep(delay)
                driver.get(target.url)
            time.sleep(int(config["capture_seconds"]))
        finally:
            if driver is not None:
                driver.quit()
            tshark.terminate()
            dnsproxy.terminate()
            tshark.wait(timeout=10)
            dnsproxy.wait(timeout=10)
            resolv.write_bytes(original_resolv)

        rows = parse_capture(
            capture,
            output_csv,
            collector_ips=host_ips(),
            timestamp_field=str(config["timestamp_field"]),
        )
        if rows == 0:
            output_csv.unlink(missing_ok=True)
            raise RuntimeError("capture produced no valid packet metadata")
        if config["keep_temporary_capture"]:
            shutil.copy2(capture, output_dir / f"{label_group}_{run_id}.pcap")
    return output_csv


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    config = json.loads(args.config.read_text(encoding="utf-8"))
    targets_path = Path(config["targets_file"])
    if not targets_path.exists():
        local_fallback = args.config.resolve().parent / targets_path.name
        if local_fallback.exists():
            targets_path = local_fallback
    targets = load_targets(targets_path)
    validate_config(config, targets)

    if config.get("dry_run", True) or not args.execute:
        print(json.dumps(dry_run_plan(config, targets), indent=2))
        return 0

    output = live_collect(config, targets)
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
