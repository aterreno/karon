---
name: local-e2e-lab
description: >-
  Runbook for launching, asserting, and troubleshooting Karon's local end-to-end
  test environment (live Node.js, Python 3, and Go workloads in testenv/) and the
  containerized Docker Compose test lab (with Syft + Grype). Use when running E2E
  tests or starting a local demo/development lab.
---

# Karon Local E2E Lab Runbook

Karon ships two self-contained local environments for testing live process discovery, served-folder resolution, SBOM extraction, CVE joins, and the web dashboard.

## Mode A: Automated Local E2E Verification (`make test-e2e`)
Spawns `karon-server`, live Node.js (`demo-node-api`), Python 3 (`demo-python-svc`), and Go (`demo-go-svc`) processes, runs `karon-agent --once`, asserts all API responses and CycloneDX exports, and cleans up automatically:

```bash
./scripts/e2e-local.sh
```

## Mode B: Interactive Local Dev Lab (`make dev-lab`)
Runs the same real local services + `karon-agent` in daemon mode (15s interval) + `karon-server` on **http://127.0.0.1:8080** (optionally seeded with enterprise K8s/VMware/bare-metal demo data):

```bash
./scripts/e2e-local.sh --keep-running --seed
```

Press `Ctrl+C` to stop all spawned services cleanly.

## Mode C: Containerized Linux Lab with Syft & Grype
Tests Linux `/proc` inspection, Anchore Syft SBOM scanning, and Anchore Grype CVE matching across real Alpine containers:

```bash
docker compose -f deploy/docker-compose.test.yml up --build
```

## Mode D: Local Kubernetes Cluster (`make k8s-lab` / `make k8s-lab-down`)
Boots a real local `kind` Kubernetes cluster (`karon-lab`) running Node.js & Python pods and our read-only `hostPID: true` DaemonSet (`testenv/k8s-lab.yaml`) with Syft, submitting to `http://host.docker.internal:8080`:

```bash
make k8s-lab
# Clean up:
make k8s-lab-down
```

## Mode E: Local Ubuntu Linux VM (`make vm-lab` / `make vm-lab-down`)
Boots a real Ubuntu 24.04 Linux VM (`karon-vm`) via Lima (`testenv/lima-vm.yaml`) running a backdated 2021 legacy workload and hardened `karon-agent.service` (`CPUQuota=10%`, `MemoryMax=128M`):

```bash
make vm-lab
# Clean up:
make vm-lab-down
```

## Mode F: Local IBM Z Mainframe & Compiled COBOL Lab (`make mainframe-lab` / `make mainframe-lab-down`)
Runs a real `linux/s390x` Ubuntu container via Docker QEMU emulation compiling and running a native `s390x` **COBOL daemon** (`testenv/mainframe-lab/ledger-svc.cbl` -> `ledger-daemon`, detected via ELF/`libcob.so.4`), our real `karon-agent-linux-s390x` binary, and a local IBM z/OSMF REST API emulator (`zosmf-sim.py`):

```bash
make mainframe-lab
# Clean up:
make mainframe-lab-down
```

## Troubleshooting
- **Missing macOS tooling**: Run `brew bundle` (or `make setup-brew`) using the repo's `Brewfile`.
- **Port conflict**: Pass `--port=18090` to `./scripts/e2e-local.sh`.
- **Inspect agent JSON directly**: `./bin/karon-agent --dry-run` prints the full snapshot & CycloneDX 1.5 SBOM to stdout without needing a server.
- **Trigger live OSV.dev / Grype CVE sync**: `curl -X POST http://127.0.0.1:8080/api/v1/vulnerabilities/sync`.
