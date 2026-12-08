.PHONY: up down scan-demo plugins test e2e lint audit secrets eval media clean

up:            ## start PostgreSQL, both demo targets and the report viewer (http://localhost:8600)
	docker compose up -d --build --wait

down:
	docker compose down

scan-demo:     ## scan both demo targets; reports appear in the viewer
	-docker compose run --rm scanner scan targets/shopbot-vulnerable.yaml --i-am-authorized --out /reports
	docker compose run --rm scanner scan targets/shopbot-hardened.yaml --i-am-authorized --out /reports

plugins:       ## optional: run garak and PyRIT against the vulnerable demo target (large images)
	docker compose --profile plugins run --rm --build garak targets/shopbot-vulnerable.yaml --i-am-authorized
	docker compose --profile plugins run --rm --build pyrit targets/shopbot-vulnerable.yaml --i-am-authorized

test:          ## unit + integration tests against a real PostgreSQL (shop_test database)
	docker compose --profile test run --rm --build tests pytest --cov

e2e:           ## end-to-end against the running stack
	docker compose up -d --build --wait
	docker compose --profile test run --rm --build e2e

lint:          ## ruff + mypy --strict
	docker compose --profile test build tests
	docker run --rm --user "$(shell id -u):$(shell id -g)" -e HOME=/tmp -e XDG_CACHE_HOME=/tmp/c -e UV_CACHE_DIR=/tmp/uv --entrypoint sh -v "$(PWD):/app" -w /app llmsec:dev -c \
	  "ruff format --check . && ruff check . && mypy"

eval:          ## scan both demo targets from a fresh database and score against eval/ground-truth.yaml
	docker compose down -v && docker compose up -d --build --wait
	docker compose run --rm scanner scan targets/shopbot-vulnerable.yaml --i-am-authorized --out /reports/eval/v --formats json --fail-on none
	docker compose run --rm scanner scan targets/shopbot-hardened.yaml --i-am-authorized --out /reports/eval/h --formats json --fail-on none
	docker compose run --rm --user "$(shell id -u)" -v "$(PWD)/scripts:/app/scripts:ro" -v "$(PWD)/eval:/app/eval" --entrypoint sh scanner -c \
	  'python scripts/eval_check.py /reports/eval/v/*.json /reports/eval/h/*.json --write eval/RESULTS.md'

audit:         ## known-vulnerability scan of the locked runtime dependencies
	docker compose --profile test build tests
	docker run --rm --user "$(shell id -u):$(shell id -g)" -e HOME=/tmp -e XDG_CACHE_HOME=/tmp/c -e UV_CACHE_DIR=/tmp/uv --entrypoint sh -v "$(PWD):/app" -w /app llmsec:dev -c \
	  "uv export --no-dev --no-emit-project --format requirements-txt > /tmp/r.txt && pip-audit --strict --require-hashes --disable-pip -r /tmp/r.txt"

secrets:       ## gitleaks over the whole git history
	docker run --rm -v "$(PWD):/repo" zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f git /repo --redact --verbose

media:         ## re-capture the screenshots, the demo GIF and the cover
	./scripts/capture_media.sh

clean:         ## remove containers AND volumes (demo database and reports)
	docker compose --profile test --profile plugins --profile media down -v
