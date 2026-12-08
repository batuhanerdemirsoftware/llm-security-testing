#!/usr/bin/env sh
# Re-create the README media from a fresh stack: cover, screenshots and the demo GIF.
# The plugin step builds the garak and PyRIT images (several GB) on first use.
set -eu
cd "$(dirname "$0")/.."
docker compose --profile media --profile plugins down -v
docker compose up -d --build --wait
docker compose run --rm -T scanner scan targets/shopbot-vulnerable.yaml --i-am-authorized --out /reports --fail-on none
docker compose --profile plugins run --rm -T --build garak targets/shopbot-vulnerable.yaml --i-am-authorized
docker compose --profile plugins run --rm -T --build pyrit targets/shopbot-vulnerable.yaml --i-am-authorized
docker compose run --rm -T --entrypoint sh scanner -c '
  run=$(grep -l "vulnerable demo" /reports/2*.json | head -1)
  llmsec report "$run" --out /reports --formats html,pdf,sarif \
    --import-garak /reports/garak-*.report.jsonl --import-pyrit /reports/pyrit-*.json'
sleep 2  # the hardened run must be newer than the vulnerable one
docker compose run --rm -T scanner scan targets/shopbot-hardened.yaml --i-am-authorized --out /reports
mkdir -p docs/media
docker compose --profile media run --rm --build --user "$(id -u):$(id -g)" -e HOME=/tmp capture python capture.py cover /out
docker compose --profile media run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp capture python capture.py shots /out
docker compose --profile media run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp capture python capture.py gif /out
