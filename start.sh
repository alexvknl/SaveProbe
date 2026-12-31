#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
test -f private/store/policy.json
ip=$(python3 - <<'PY'
from configure import validate
import json
d=json.load(open("private/config.json"))
print(validate(d["nas_ip"],d["profiles"])[0])
PY
)
docker run -d --name saveprobe-public --restart unless-stopped \
  --user "$(stat -c '%u:%g' private/store)" --cap-drop ALL --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=32m \
  -e PYTHONDONTWRITEBYTECODE=1 -p "$ip:8795:8795" \
  -v "$PWD/sync-v13.py:/app/sync-v13.py:ro" \
  -v "$PWD/backup-base-v09.py:/app/backup-base-v09.py:ro" \
  -v "$PWD/dashboard.html:/app/dashboard.html:ro" \
  -v "$PWD/control-v09.py:/app/control-v09.py:ro" \
  -v "$PWD/private/store:/store" \
  -w /app python:3.12-slim python -u sync-v13.py
echo "Dashboard: http://$ip:8795/ (initially paused)"
