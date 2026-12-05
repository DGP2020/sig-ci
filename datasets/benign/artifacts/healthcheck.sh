#!/bin/bash
# Standard local service health probe executed by systemd timer
set -euo pipefail
curl -fsS --max-time 2 http://127.0.0.1:8080/healthz >/dev/null
echo "status=healthy"
