VERSION ?= $(shell (git describe --tags --exact-match 2>/dev/null || cat VERSION) | sed 's/^v//')
LDFLAGS := -s -w -X github.com/karon-sh/karon/internal/version.Version=$(VERSION)

.PHONY: build build-go build-linux build-aix build-windows build-web test test-go test-web test-e2e test-guides fuzz bench dev-lab run-server run-agent-once docker-lab mock-prod mock-prod-verify mock-prod-drift mock-prod-down k8s-lab k8s-lab-down vm-lab vm-lab-down mainframe-lab mainframe-lab-down setup-brew clean

build: build-go build-web

build-go:
	go build -ldflags="$(LDFLAGS)" -o bin/karon-agent ./cmd/karon-agent
	go build -ldflags="$(LDFLAGS)" -o bin/karon-server ./cmd/karon-server

# Static zero-CGO Linux binaries (zero glibc dependency — x86_64, ARM64, IBM Z s390x, IBM Power ppc64le)
build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o bin/karon-agent-linux-amd64 ./cmd/karon-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o bin/karon-agent-linux-arm64 ./cmd/karon-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=s390x go build -ldflags="$(LDFLAGS)" -o bin/karon-agent-linux-s390x ./cmd/karon-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=ppc64le go build -ldflags="$(LDFLAGS)" -o bin/karon-agent-linux-ppc64le ./cmd/karon-agent

# IBM AIX 7.2+ Power binary (ppc64)
build-aix:
	CGO_ENABLED=0 GOOS=aix GOARCH=ppc64 go build -ldflags="$(LDFLAGS)" -o bin/karon-agent-aix-ppc64 ./cmd/karon-agent

# Windows Server / IIS static binary (amd64)
build-windows:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o bin/karon-agent-windows-amd64.exe ./cmd/karon-agent

build-web:
	VITE_KARON_VERSION=$(VERSION) npm --prefix web run build

test: test-go test-web

test-go:
	go test -v -race ./...

test-web:
	npm --prefix web test

test-e2e: build
	./scripts/e2e-local.sh

test-guides:
	./scripts/verify-guides.sh

fuzz:
	go test -fuzz=FuzzExtractPackageLock -fuzztime=5s ./internal/agent
	go test -fuzz=FuzzExtractPomXML -fuzztime=5s ./internal/agent
	go test -fuzz=FuzzExtractGoMod -fuzztime=5s ./internal/agent
	go test -fuzz=FuzzRedactCmdline -fuzztime=5s ./internal/agent
	go test -fuzz=FuzzInspectCobolParsers -fuzztime=5s ./internal/agent

bench:
	go test -bench=. -benchmem -benchtime=2s -run=^$$ ./internal/server/...

dev-lab: build
	./scripts/e2e-local.sh --keep-running --seed

run-server: build
	./bin/karon-server --addr=:8080 --db=karon.db --web-dir=web/dist --seed-demo

run-agent-once: build-go
	./bin/karon-agent --once --server=http://localhost:8080 --app=local-workstation --env=dev --team=engineering

docker-lab:
	docker compose -f deploy/docker-compose.test.yml up --build

mock-prod:
	docker compose -f testenv/mock-prod/docker-compose.yml up -d --build
	@echo ""
	@echo "Karon Fake Production Estate starting:"
	@echo "  - Karon Console:            http://127.0.0.1:8080/app  (and https://127.0.0.1:8443)"
	@echo "  - Mock Slack/Snow/DX Inbox: http://127.0.0.1:9099"
	@echo "  - Prometheus Metrics:       http://127.0.0.1:9090"
	@echo "Run 'make mock-prod-verify' in ~20s to validate the entire stack end-to-end."

mock-prod-verify:
	./testenv/mock-prod/verify.sh

mock-prod-drift:
	./testenv/mock-prod/drift.sh

mock-prod-down:
	docker compose -f testenv/mock-prod/docker-compose.yml down -v --remove-orphans

setup-brew:
	brew bundle

k8s-lab:
	docker build --provenance=false -t karon-agent:local -f deploy/Dockerfile.agent .
	kind get clusters | grep -qx karon-lab || kind create cluster --name karon-lab
	kind load docker-image karon-agent:local --name karon-lab
	kubectl apply -f testenv/k8s-lab.yaml
	kubectl -n workloads rollout status deploy/k8s-demo-node-api deploy/k8s-demo-python-svc --timeout=90s
	kubectl -n karon-system rollout status ds/karon-agent --timeout=90s

k8s-lab-down:
	kind delete cluster --name karon-lab

vm-lab: build-linux
	limactl start --name=karon-vm --tty=false --set='.mounts[0].location="$(CURDIR)"' testenv/lima-vm.yaml

vm-lab-down:
	limactl delete --force karon-vm

mainframe-lab: build-linux
	./testenv/mainframe-lab/run.sh

mainframe-lab-down:
	./testenv/mainframe-lab/stop.sh

bench-budget:
	go test -v -run TestAgent500ProcessOverheadBudget ./internal/agent/...
	go test -bench=BenchmarkAgent500ProcessSweep -benchmem -benchtime=5x ./internal/agent/...

record-demo:
	node scripts/record-demo.mjs --url=$${KARON_DEMO_URL:-http://127.0.0.1:8080/app} --out-dir=$${KARON_DEMO_OUT_DIR:-./demo-out}

clean:
	rm -rf bin/ web/dist/ karon.db karon.db-wal karon.db-shm
