#!/usr/bin/env bash
# Stop every RailCop process. Matches on the Node script names only, so it can
# never match the shell that invoked it.
set -u
pids=$(ps -eo pid,args | grep -E "node .*(railcop/)?(broker/broker\.js|barrier/barrier\.js|server/server\.js|scripts/train-sim\.js|scripts/run-all\.js|security/attack|security/.*\.js)" | grep -v grep | awk '{print $1}')
if [ -z "$pids" ]; then echo "[stop-all] nothing running"; exit 0; fi
echo "[stop-all] stopping: $pids"
kill $pids 2>/dev/null
sleep 1
pids=$(ps -eo pid,args | grep -E "node .*(railcop/)?(broker/broker\.js|barrier/barrier\.js|server/server\.js|scripts/train-sim\.js|scripts/run-all\.js)" | grep -v grep | awk '{print $1}')
[ -n "$pids" ] && kill -9 $pids 2>/dev/null
echo "[stop-all] done"
