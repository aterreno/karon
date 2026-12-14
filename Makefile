.PHONY: build build-go build-linux build-web test test-go test-web test-e2e dev-lab run-server run-agent-once docker-lab clean

build: build-go build-web

build-go:
	go build -o bin/karon-agent ./cmd/karon-agent
	go build -o bin/karon-server ./cmd/karon-server

# Static zero-CGO Linux binaries (zero glibc dependency — runs on RHEL 7, CentOS 7, Ubuntu 18.04+, bare metal)
build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/karon-agent-linux-amd64 ./cmd/karon-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o bin/karon-agent-linux-arm64 ./cmd/karon-agent

build-web:
	npm --prefix web run build

test: test-go test-web

test-go:
	go test -v -race ./...

test-web:
	npm --prefix web test

test-e2e: build
	./scripts/e2e-local.sh

dev-lab: build
	./scripts/e2e-local.sh --keep-running --seed

run-server: build
	./bin/karon-server --addr=:8080 --db=karon.db --web-dir=web/dist --seed-demo

run-agent-once: build-go
	./bin/karon-agent --once --server=http://localhost:8080 --app=local-workstation --env=dev --team=engineering

docker-lab:
	docker compose -f deploy/docker-compose.test.yml up --build

clean:
	rm -rf bin/ web/dist/ karon.db karon.db-wal karon.db-shm
