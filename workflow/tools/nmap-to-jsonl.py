#!/usr/bin/env python3
"""Convert confirmed open ports from a successful nmap XML run to JSONL."""

import argparse
import json
import pathlib
import sys
import xml.etree.ElementTree as ET


def rows(xml_path, asset):
    root = ET.parse(xml_path).getroot()
    finished = root.find("./runstats/finished")
    if finished is None or finished.get("exit") != "success":
        raise ValueError("nmap did not finish successfully")
    for port in root.findall(".//port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        service = port.find("service")
        yield {
            "asset": asset,
            "port": int(port.get("portid")),
            "protocol": port.get("protocol"),
            "service": service.get("name") if service is not None else None,
            "version": service.get("version") if service is not None else None,
            "evidence": str(xml_path),
        }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--asset", required=True)
    ap.add_argument("--xml", required=True)
    args = ap.parse_args()
    try:
        for row in rows(pathlib.Path(args.xml), args.asset):
            print(json.dumps(row, sort_keys=True))
    except (OSError, ValueError, ET.ParseError) as exc:
        print(f"nmap-jsonl: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
