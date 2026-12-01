#!/bin/bash
# TOTOLINK EX200 - login-state gate check.
#   ./check_degradation.sh [http://host:port]
# Control (gate present) vs degraded (gate removed) vs restored.
set -u
BASE="${1:-http://127.0.0.1:18080}"
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 8 "$BASE$1"; }
echo "gate present:  /home.asp=$(code /home.asp)  /config.dat=$(code /config.dat)"
echo "now remove /tmp/loginAuth on the lab instance (or send the setPasswordCfg request)"
echo "gate absent:   /home.asp=$(code /home.asp)  /config.dat=$(code /config.dat)"
