# GATEKEEPER make targets.
#   make install   install the package (editable) + test deps
#   make scan      scan the seeded sample-vulnerable dir (offline by default)
#   make test      run the offline test suite
#   make demo      full story: scan (fails) -> baseline -> rescan (passes)
#   make build     build the Docker image
#   make clean     remove generated reports

PY ?= python
SAMPLE ?= ./sample-vulnerable
OUT ?= gatekeeper-reports

.PHONY: install scan test demo build clean

install:
	$(PY) -m pip install -e .
	$(PY) -m pip install pytest

scan:
	gatekeeper scan $(SAMPLE) --out $(OUT)

test:
	$(PY) -m pytest -q

demo:
	@echo "== 1. Scan vulnerable sample (no baseline) -> gate FAILS (exit 1) =="
	-gatekeeper scan $(SAMPLE) --out $(OUT)
	@echo ""
	@echo "== 2. Snapshot a baseline of current findings =="
	gatekeeper baseline $(SAMPLE) --out baseline.sarif
	@echo ""
	@echo "== 3. Re-scan against the baseline -> only NEW findings gate -> PASS (exit 0) =="
	gatekeeper scan $(SAMPLE) --baseline baseline.sarif --out $(OUT)
	@echo ""
	@echo "Open $(OUT)/gatekeeper-report.html for the dashboard."

build:
	docker build -t gatekeeper:latest .

clean:
	rm -rf $(OUT) baseline.sarif .pytest_cache
	find . -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
