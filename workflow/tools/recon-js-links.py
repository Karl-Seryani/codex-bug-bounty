#!/usr/bin/env python3
"""Extract script src URLs from an httpx stored response after checking its hash."""

import argparse
import hashlib
from html.parser import HTMLParser
import pathlib
import sys
from urllib.parse import urljoin, urlsplit


class Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.sources = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "script":
            for key, value in attrs:
                if key.lower() == "src" and value:
                    self.sources.append(value)


def extract(path, base_url, expected_sha256):
    raw = pathlib.Path(path).read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected_sha256:
        raise ValueError(f"response SHA-256 mismatch: expected {expected_sha256}, got {actual}")
    parts = raw.split(b"\r\n\r\n", 2)
    if len(parts) != 3 or not parts[1].startswith(b"HTTP/"):
        raise ValueError("stored response does not have observed httpx request/response framing")
    parser = Scripts()
    parser.feed(parts[2].decode("utf-8", errors="replace"))
    urls = set()
    for src in parser.sources:
        candidate = urljoin(base_url, src)
        parsed = urlsplit(candidate)
        if parsed.scheme in ("http", "https") and parsed.hostname and not parsed.username:
            urls.add(candidate)
    return sorted(urls)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--response", required=True)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--sha256", required=True)
    args = ap.parse_args()
    try:
        for url in extract(args.response, args.base_url, args.sha256):
            print(url)
    except (OSError, ValueError) as exc:
        print(f"js-links: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
