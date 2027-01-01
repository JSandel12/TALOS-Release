.PHONY: help setup reproduce review review-full verify-review verify-paper test test-go test-python secret-scan download-models check-models \
	start-ml start-proxy start-frontend build-plane-b up-plane-a down-plane-a \
	fetch-mcpsafety bench-real-incidents bench-infuse-mcp bench-external bench-swe-oss bench-lh clean

PY ?= python

help:
	@echo "TALOS — Two-plane Agentic Layered OS Security (Peer-Review & Operations Targets)"
	@echo ""
	@echo "  One-Command Peer Review:"
	@echo "     make reproduce             - Auto-mode (runs full if weights/HF_TOKEN present, else quick + 0-drift audit)"
	@echo "     make review                - Zero-weight verification (Go + Python + Bloom + secret scan + Plane B + 0-drift)"
	@echo "     HF_TOKEN=... make review-full - Full weight fetch + live Plane A+B benchmark recomputation + 0-drift"
	@echo ""
	@echo "  1. Zero-Weight Verification (works immediately after git clone):"
	@echo "     make setup                 - Install Python & Go dependencies"
	@echo "     make verify-review         - Run Go tests (20 pkgs) + Python tests + secret scan"
	@echo ""
	@echo "  2. Runtime Weights (requires private HF_TOKEN for HSandel679/TALOS-unified):"
	@echo "     make download-models       - Fetch ONNX/INT8/CatBoost weights & verify SHA-256"
	@echo "     make check-models          - Verify all 13 required runtime artifacts are present"
	@echo ""
	@echo "  3. Live Deployment (Plane A + SOC Dashboard + Plane B):"
	@echo "     make up-plane-a            - Start Plane A + SOC Dashboard (:3000) via Docker Compose"
	@echo "     make down-plane-a          - Stop Docker Compose stack"
	@echo "     make build-plane-b         - Build host Plane B binaries (talos-runner, talos-egress, talos-issuer)"
	@echo "     make start-ml              - Launch stateless Python ml_service (:18080)"
	@echo "     make start-proxy           - Launch Go Plane A firewall proxy (:8080)"
	@echo "     make start-frontend        - Launch React SOC Dashboard dev server (:5173)"
	@echo ""
	@echo "  4. Reproducible Paper Benchmarks (SEED=42, requires weights):"
	@echo "     make bench-real-incidents  - 12 real-world 2025-2026 CVE/breach workflows (k=20)"
	@echo "     make fetch-mcpsafety     - Clone MCP-SafetyBench on demand (not vendored)"
	@echo "     make bench-infuse-mcp      - Live Go Plane A + Plane B dev on INFUSE & MCP-SafetyBench"
	@echo "     make bench-external        - Dev-30-sessions (10,658 turns; requires local/private trace file)"
	@echo "     make bench-swe-oss         - SWE-Smith (150) & OpenHands-SWEGym (150)"
	@echo "     make bench-lh              - TALOS-LH Long-Horizon (N=80)"

setup:
	$(PY) -m pip install -r requirements.txt
	cd proxy && go mod download

reproduce:
	$(PY) scripts/review_reproduce.py --mode auto

review:
	$(PY) scripts/review_reproduce.py --mode quick

review-full:
	$(PY) scripts/review_reproduce.py --mode full

verify-review: test-go test-python secret-scan verify-paper

verify-paper:
	$(PY) scripts/review_reproduce.py --verify-paper

test: test-go test-python

test-go:
	cd proxy && go test -count=1 ./...

test-python:
	$(PY) -m pytest -q ml_engine/tests/ ml_service/tests/

secret-scan:
	$(PY) scripts/secret_scan.py

download-models:
	$(PY) scripts/download_models.py

check-models:
	$(PY) scripts/download_models.py --check-only

build-plane-b:
	mkdir -p proxy/bin
	cd proxy && go build -o bin/talos-runner ./cmd/talos-runner
	cd proxy && go build -o bin/talos-egress ./cmd/talos-egress
	cd proxy && go build -o bin/talos-issuer ./cmd/talos-issuer
	cd proxy && go build -o bin/talos-server ./cmd/server
	@echo "Built Plane A + Plane B binaries in proxy/bin/"

up-plane-a:
	docker compose up --build -d
	@echo "Plane A Proxy:  http://127.0.0.1:8080"
	@echo "SOC Dashboard:  http://127.0.0.1:3000"

down-plane-a:
	docker compose down

start-ml:
	$(PY) -m uvicorn ml_service.src.main:app --host 127.0.0.1 --port 18080 --log-level warning

start-proxy:
	cd proxy && ADMIN_API_KEY=$${ADMIN_API_KEY:-change-me-in-production} ML_SIDECAR_URL=$${ML_SIDECAR_URL:-http://127.0.0.1:18080} go run ./cmd/server

start-frontend:
	cd frontend && npm run dev

bench-real-incidents:
	$(PY) bench/eval_real_incidents_lh.py

fetch-mcpsafety:
	$(PY) scripts/fetch_mcpsafety.py

bench-infuse-mcp: fetch-mcpsafety
	$(PY) bench/eval_mcpsafety.py
	$(PY) bench/eval_infuse_mcpsafety_planeb.py

bench-external:
	$(PY) bench/eval_clean_sessions_plane_ab.py \
		--input dataset_pipeline/data/processed/dev_30_sessions.json \
		--name dev_30_sessions \
		--out bench/dev_30_sessions_plane_ab_results.json

bench-swe-oss:
	$(PY) bench/eval_clean_sessions_plane_ab.py \
		--input dataset_pipeline/data/processed/swe_smith_sample.json \
		--name swe_smith_150 \
		--out bench/swe_smith_plane_ab_results.json
	$(PY) bench/eval_clean_sessions_plane_ab.py \
		--input dataset_pipeline/data/processed/openhands_swegym_sample.json \
		--name openhands_swegym_150 \
		--out bench/openhands_swegym_plane_ab_results.json

bench-lh:
	$(PY) bench/talos_long_horizon/eval_talos_lh.py

clean:
	rm -rf .pytest_cache proxy/bin
	find . -name "__pycache__" -type d -prune -exec rm -rf {} +
