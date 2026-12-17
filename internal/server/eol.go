package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

var eolCatalogMu sync.RWMutex

// EOLInfo captures End-of-Life lifecycle intelligence for a live runtime or OS (aligned with endoflife.date).
type EOLInfo struct {
	Status      string `json:"eol_status"`             // eol, approaching, supported, unknown
	EOLDate     string `json:"eol_date,omitempty"`     // YYYY-MM-DD
	Cycle       string `json:"eol_cycle,omitempty"`    // matched major/minor cycle
	LatestCycle string `json:"latest_cycle,omitempty"` // recommended supported cycle
}

type eolCycle struct {
	cycle   string
	eolDate string // YYYY-MM-DD
}

type eolProduct struct {
	latest string
	cycles []eolCycle
}

// Curated endoflife.date catalog (offline-first so Karon works cleanly in air-gapped & cloud environments).
var eolCatalog = map[string]eolProduct{
	"java": {
		latest: "21 LTS",
		cycles: []eolCycle{
			{cycle: "1.8", eolDate: "2022-03-31"}, // Premier support ended; legacy extended only
			{cycle: "8", eolDate: "2022-03-31"},
			{cycle: "11", eolDate: "2026-10-31"},
			{cycle: "17", eolDate: "2027-10-31"},
			{cycle: "21", eolDate: "2029-09-30"},
			{cycle: "25", eolDate: "2033-09-30"},
		},
	},
	"nodejs": {
		latest: "22 LTS",
		cycles: []eolCycle{
			{cycle: "10", eolDate: "2021-04-30"},
			{cycle: "12", eolDate: "2022-04-30"},
			{cycle: "14", eolDate: "2023-04-30"},
			{cycle: "16", eolDate: "2023-09-11"},
			{cycle: "18", eolDate: "2025-04-30"},
			{cycle: "20", eolDate: "2026-04-30"},
			{cycle: "22", eolDate: "2027-04-30"},
			{cycle: "24", eolDate: "2028-04-30"},
			{cycle: "26", eolDate: "2029-04-30"},
		},
	},
	"python": {
		latest: "3.13",
		cycles: []eolCycle{
			{cycle: "2.7", eolDate: "2020-01-01"},
			{cycle: "3.5", eolDate: "2020-09-13"},
			{cycle: "3.6", eolDate: "2021-12-23"},
			{cycle: "3.7", eolDate: "2023-06-27"},
			{cycle: "3.8", eolDate: "2024-10-07"},
			{cycle: "3.9", eolDate: "2025-10-31"},
			{cycle: "3.10", eolDate: "2026-10-31"},
			{cycle: "3.11", eolDate: "2027-10-31"},
			{cycle: "3.12", eolDate: "2028-10-31"},
			{cycle: "3.13", eolDate: "2029-10-31"},
			{cycle: "3.14", eolDate: "2030-10-31"},
		},
	},
	"go": {
		latest: "1.26",
		cycles: []eolCycle{
			{cycle: "1.20", eolDate: "2024-02-06"},
			{cycle: "1.21", eolDate: "2024-08-13"},
			{cycle: "1.22", eolDate: "2025-02-11"},
			{cycle: "1.23", eolDate: "2025-08-12"},
			{cycle: "1.24", eolDate: "2026-02-11"},
			{cycle: "1.25", eolDate: "2026-08-12"},
			{cycle: "1.26", eolDate: "2027-02-11"},
			{cycle: "1.27", eolDate: "2027-08-12"},
		},
	},
	"php": {
		latest: "8.4",
		cycles: []eolCycle{
			{cycle: "7.2", eolDate: "2020-11-30"},
			{cycle: "7.3", eolDate: "2021-12-06"},
			{cycle: "7.4", eolDate: "2022-11-28"},
			{cycle: "8.0", eolDate: "2023-11-26"},
			{cycle: "8.1", eolDate: "2025-12-31"},
			{cycle: "8.2", eolDate: "2026-12-31"},
			{cycle: "8.3", eolDate: "2027-12-31"},
			{cycle: "8.4", eolDate: "2028-12-31"},
		},
	},
	"ruby": {
		latest: "3.4",
		cycles: []eolCycle{
			{cycle: "2.7", eolDate: "2023-03-31"},
			{cycle: "3.0", eolDate: "2024-04-23"},
			{cycle: "3.1", eolDate: "2025-03-31"},
			{cycle: "3.2", eolDate: "2026-03-31"},
			{cycle: "3.3", eolDate: "2027-03-31"},
			{cycle: "3.4", eolDate: "2028-03-31"},
		},
	},
	"rust": {
		latest: "1.88",
		cycles: []eolCycle{
			{cycle: "1.70", eolDate: "2023-08-24"},
			{cycle: "1.75", eolDate: "2024-03-21"},
			{cycle: "1.80", eolDate: "2024-10-17"},
			{cycle: "1.82", eolDate: "2025-01-09"},
			{cycle: "1.85", eolDate: "2025-06-26"},
			{cycle: "1.88", eolDate: "2027-06-30"},
		},
	},
	"elixir": {
		latest: "1.18",
		cycles: []eolCycle{
			{cycle: "1.14", eolDate: "2024-06-30"},
			{cycle: "1.15", eolDate: "2025-06-30"},
			{cycle: "1.16", eolDate: "2026-06-30"},
			{cycle: "1.17", eolDate: "2027-06-30"},
			{cycle: "1.18", eolDate: "2028-06-30"},
		},
	},
	"dotnet": {
		latest: "10.0 LTS",
		cycles: []eolCycle{
			{cycle: "3.1", eolDate: "2022-12-13"},
			{cycle: "5", eolDate: "2022-05-10"},
			{cycle: "6", eolDate: "2024-11-12"},
			{cycle: "7", eolDate: "2024-05-14"},
			{cycle: "8", eolDate: "2026-11-10"},
			{cycle: "9", eolDate: "2026-11-10"},
			{cycle: "10", eolDate: "2028-11-14"},
		},
	},
	"dotnet-framework": {
		latest: "4.8.1 (or .NET 8/9)",
		cycles: []eolCycle{
			{cycle: "4.5", eolDate: "2016-01-12"},
			{cycle: "4.6", eolDate: "2022-04-26"},
			{cycle: "4.6.1", eolDate: "2022-04-26"},
			{cycle: "4.6.2", eolDate: "2027-01-12"},
			{cycle: "4.7", eolDate: "2027-01-12"},
			{cycle: "4.7.2", eolDate: "2029-01-09"},
			{cycle: "4.8", eolDate: "2031-10-14"},
		},
	},
	"nginx": {
		latest: "1.28",
		cycles: []eolCycle{
			{cycle: "1.22", eolDate: "2023-04-11"},
			{cycle: "1.24", eolDate: "2024-05-29"},
			{cycle: "1.26", eolDate: "2026-04-30"},
			{cycle: "1.28", eolDate: "2027-04-30"},
		},
	},
	// Mainframe & Enterprise Middleware (IBM Z / z/OS)
	"cics": {
		latest: "6.2",
		cycles: []eolCycle{
			{cycle: "5.4", eolDate: "2022-12-31"},
			{cycle: "5.5", eolDate: "2024-12-31"},
			{cycle: "5.6", eolDate: "2025-12-31"},
			{cycle: "6.1", eolDate: "2027-06-30"},
			{cycle: "6.2", eolDate: "2029-06-30"},
		},
	},
	"cobol": {
		latest: "6.4",
		cycles: []eolCycle{
			{cycle: "2.2", eolDate: "2020-12-31"}, // GnuCOBOL 2.2
			{cycle: "3.1", eolDate: "2024-06-30"}, // GnuCOBOL 3.1 (Debian 12 / legacy)
			{cycle: "3.2", eolDate: "2028-06-30"}, // GnuCOBOL 3.2
			{cycle: "4.2", eolDate: "2022-04-30"}, // IBM Enterprise COBOL 4.2
			{cycle: "6.1", eolDate: "2022-09-30"}, // IBM Enterprise COBOL 6.1
			{cycle: "6.2", eolDate: "2024-09-30"}, // IBM Enterprise COBOL 6.2
			{cycle: "6.3", eolDate: "2026-09-30"}, // IBM Enterprise COBOL 6.3
			{cycle: "6.4", eolDate: "2028-09-30"}, // IBM Enterprise COBOL 6.4
		},
	},
	"db2": {
		latest: "13",
		cycles: []eolCycle{
			{cycle: "11", eolDate: "2021-03-31"},
			{cycle: "12", eolDate: "2026-09-30"},
			{cycle: "13", eolDate: "2029-09-30"},
		},
	},
	"ibm-mq": {
		latest: "9.4 LTS",
		cycles: []eolCycle{
			{cycle: "9.1", eolDate: "2023-09-30"},
			{cycle: "9.2", eolDate: "2025-09-30"},
			{cycle: "9.3", eolDate: "2027-09-30"},
			{cycle: "9.4", eolDate: "2029-09-30"},
		},
	},
	// Operating Systems
	"zos": {
		latest: "3.1",
		cycles: []eolCycle{
			{cycle: "2.3", eolDate: "2022-09-30"},
			{cycle: "2.4", eolDate: "2024-09-30"},
			{cycle: "2.5", eolDate: "2026-09-30"},
			{cycle: "3.1", eolDate: "2028-09-30"},
		},
	},
	"sles": {
		latest: "15",
		cycles: []eolCycle{
			{cycle: "10", eolDate: "2016-07-31"},
			{cycle: "11", eolDate: "2019-03-31"},
			{cycle: "12", eolDate: "2024-10-31"},
			{cycle: "15", eolDate: "2028-07-31"},
		},
	},
	"opensuse": {
		latest: "15.6",
		cycles: []eolCycle{
			{cycle: "11", eolDate: "2011-01-14"},
			{cycle: "12", eolDate: "2015-01-31"},
			{cycle: "13", eolDate: "2017-01-16"},
			{cycle: "15.4", eolDate: "2023-12-07"},
			{cycle: "15.5", eolDate: "2024-12-31"},
			{cycle: "15.6", eolDate: "2026-04-30"},
		},
	},
	"oracle-linux": {
		latest: "9",
		cycles: []eolCycle{
			{cycle: "6", eolDate: "2021-03-31"},
			{cycle: "7", eolDate: "2024-12-31"},
			{cycle: "8", eolDate: "2029-07-31"},
			{cycle: "9", eolDate: "2032-06-30"},
		},
	},
	"aix": {
		latest: "7.3",
		cycles: []eolCycle{
			{cycle: "6.1", eolDate: "2017-04-30"},
			{cycle: "7.1", eolDate: "2023-04-30"},
			{cycle: "7.2", eolDate: "2026-04-30"},
			{cycle: "7.3", eolDate: "2029-12-31"},
		},
	},
	"esxi": {
		latest: "8.0",
		cycles: []eolCycle{
			{cycle: "6.0", eolDate: "2020-03-12"},
			{cycle: "6.5", eolDate: "2022-10-15"},
			{cycle: "6.7", eolDate: "2022-10-15"},
			{cycle: "7.0", eolDate: "2025-10-02"},
			{cycle: "8.0", eolDate: "2027-10-11"},
		},
	},
	"vcenter": {
		latest: "8.0",
		cycles: []eolCycle{
			{cycle: "6.5", eolDate: "2022-10-15"},
			{cycle: "6.7", eolDate: "2022-10-15"},
			{cycle: "7.0", eolDate: "2025-10-02"},
			{cycle: "8.0", eolDate: "2027-10-11"},
		},
	},
	"ubuntu": {
		latest: "24.04 LTS",
		cycles: []eolCycle{
			{cycle: "16.04", eolDate: "2021-04-30"},
			{cycle: "18.04", eolDate: "2023-05-31"},
			{cycle: "20.04", eolDate: "2025-05-31"},
			{cycle: "22.04", eolDate: "2027-04-01"},
			{cycle: "24.04", eolDate: "2029-05-31"},
			{cycle: "26.04", eolDate: "2031-05-31"},
		},
	},
	"rhel": {
		latest: "9",
		cycles: []eolCycle{
			{cycle: "6", eolDate: "2020-11-30"},
			{cycle: "7", eolDate: "2024-06-30"},
			{cycle: "8", eolDate: "2029-05-31"},
			{cycle: "9", eolDate: "2032-05-31"},
		},
	},
	"debian": {
		latest: "12",
		cycles: []eolCycle{
			{cycle: "9", eolDate: "2022-06-30"},
			{cycle: "10", eolDate: "2024-06-30"},
			{cycle: "11", eolDate: "2026-08-31"},
			{cycle: "12", eolDate: "2028-06-30"},
			{cycle: "13", eolDate: "2030-06-30"},
		},
	},
	"windows-server": {
		latest: "2025",
		cycles: []eolCycle{
			{cycle: "2012", eolDate: "2023-10-10"},
			{cycle: "2012-r2", eolDate: "2023-10-10"},
			{cycle: "2016", eolDate: "2027-01-12"},
			{cycle: "2019", eolDate: "2029-01-09"},
			{cycle: "2022", eolDate: "2031-10-14"},
			{cycle: "2025", eolDate: "2034-10-10"},
		},
	},
	"alpine": {
		latest: "3.22",
		cycles: []eolCycle{
			{cycle: "3.17", eolDate: "2024-11-22"},
			{cycle: "3.18", eolDate: "2025-05-09"},
			{cycle: "3.19", eolDate: "2025-11-01"},
			{cycle: "3.20", eolDate: "2026-04-01"},
			{cycle: "3.21", eolDate: "2026-11-01"},
			{cycle: "3.22", eolDate: "2027-05-01"},
			{cycle: "3.23", eolDate: "2027-11-01"},
		},
	},
	// Backend Infrastructure, Brokers, Datastores, Search & Proxies (endoflife.date parity)
	"postgres": {
		latest: "17",
		cycles: []eolCycle{
			{cycle: "11", eolDate: "2023-11-09"},
			{cycle: "12", eolDate: "2024-11-14"},
			{cycle: "13", eolDate: "2025-11-13"},
			{cycle: "14", eolDate: "2026-11-12"},
			{cycle: "15", eolDate: "2027-11-11"},
			{cycle: "16", eolDate: "2028-11-09"},
			{cycle: "17", eolDate: "2029-11-08"},
			{cycle: "18", eolDate: "2030-11-14"},
		},
	},
	"mysql": {
		latest: "8.4 LTS",
		cycles: []eolCycle{
			{cycle: "5.7", eolDate: "2023-10-31"},
			{cycle: "8.0", eolDate: "2026-04-30"},
			{cycle: "8.4", eolDate: "2032-04-30"},
			{cycle: "9.0", eolDate: "2024-10-31"},
		},
	},
	"mariadb": {
		latest: "11.4 LTS",
		cycles: []eolCycle{
			{cycle: "10.4", eolDate: "2024-06-18"},
			{cycle: "10.5", eolDate: "2025-06-24"},
			{cycle: "10.6", eolDate: "2026-07-06"},
			{cycle: "10.11", eolDate: "2028-02-16"},
			{cycle: "11.4", eolDate: "2029-05-29"},
		},
	},
	"mongodb": {
		latest: "8.0",
		cycles: []eolCycle{
			{cycle: "4.4", eolDate: "2024-02-29"},
			{cycle: "5.0", eolDate: "2024-10-31"},
			{cycle: "6.0", eolDate: "2025-07-31"},
			{cycle: "7.0", eolDate: "2027-08-31"},
			{cycle: "8.0", eolDate: "2029-10-31"},
		},
	},
	"redis": {
		latest: "7.4 / Valkey 8",
		cycles: []eolCycle{
			{cycle: "5.0", eolDate: "2022-04-30"},
			{cycle: "6.0", eolDate: "2023-06-30"},
			{cycle: "6.2", eolDate: "2026-04-30"},
			{cycle: "7.0", eolDate: "2024-08-15"},
			{cycle: "7.2", eolDate: "2026-08-31"},
			{cycle: "7.4", eolDate: "2028-07-31"},
			{cycle: "8.0", eolDate: "2029-05-31"},
		},
	},
	"valkey": {
		latest: "8.1",
		cycles: []eolCycle{
			{cycle: "7.2", eolDate: "2026-12-31"},
			{cycle: "8.0", eolDate: "2028-09-30"},
			{cycle: "8.1", eolDate: "2029-03-31"},
		},
	},
	"kafka": {
		latest: "4.0",
		cycles: []eolCycle{
			{cycle: "2.8", eolDate: "2022-04-30"},
			{cycle: "3.3", eolDate: "2023-10-31"},
			{cycle: "3.4", eolDate: "2024-02-28"},
			{cycle: "3.5", eolDate: "2024-06-30"},
			{cycle: "3.6", eolDate: "2024-10-31"},
			{cycle: "3.7", eolDate: "2025-03-31"},
			{cycle: "3.8", eolDate: "2025-08-31"},
			{cycle: "3.9", eolDate: "2026-11-30"},
			{cycle: "4.0", eolDate: "2028-03-31"},
		},
	},
	"rabbitmq": {
		latest: "4.0",
		cycles: []eolCycle{
			{cycle: "3.9", eolDate: "2023-01-31"},
			{cycle: "3.10", eolDate: "2023-07-31"},
			{cycle: "3.11", eolDate: "2024-07-31"},
			{cycle: "3.12", eolDate: "2024-12-31"},
			{cycle: "3.13", eolDate: "2025-12-31"},
			{cycle: "4.0", eolDate: "2027-09-30"},
			{cycle: "4.1", eolDate: "2028-06-30"},
		},
	},
	"activemq": {
		latest: "6.1 / Artemis 2.38",
		cycles: []eolCycle{
			{cycle: "5.16", eolDate: "2023-11-30"},
			{cycle: "5.17", eolDate: "2024-11-30"},
			{cycle: "5.18", eolDate: "2026-06-30"},
			{cycle: "6.0", eolDate: "2025-12-31"},
			{cycle: "6.1", eolDate: "2028-06-30"},
		},
	},
	"elasticsearch": {
		latest: "8.17",
		cycles: []eolCycle{
			{cycle: "6.8", eolDate: "2022-02-10"},
			{cycle: "7.17", eolDate: "2026-01-15"},
			{cycle: "8.11", eolDate: "2025-05-07"},
			{cycle: "8.15", eolDate: "2026-02-07"},
			{cycle: "8.17", eolDate: "2027-12-31"},
			{cycle: "9.0", eolDate: "2029-12-31"},
		},
	},
	"opensearch": {
		latest: "2.19",
		cycles: []eolCycle{
			{cycle: "1.3", eolDate: "2024-09-30"},
			{cycle: "2.11", eolDate: "2024-10-31"},
			{cycle: "2.15", eolDate: "2025-06-30"},
			{cycle: "2.17", eolDate: "2026-06-30"},
			{cycle: "2.19", eolDate: "2027-12-31"},
			{cycle: "3.0", eolDate: "2029-12-31"},
		},
	},
	"cassandra": {
		latest: "5.0",
		cycles: []eolCycle{
			{cycle: "3.11", eolDate: "2023-12-31"},
			{cycle: "4.0", eolDate: "2024-12-31"},
			{cycle: "4.1", eolDate: "2027-12-31"},
			{cycle: "5.0", eolDate: "2029-09-30"},
		},
	},
	"clickhouse": {
		latest: "25.3 LTS",
		cycles: []eolCycle{
			{cycle: "22.8", eolDate: "2023-08-31"},
			{cycle: "23.8", eolDate: "2024-08-31"},
			{cycle: "24.3", eolDate: "2025-03-31"},
			{cycle: "24.8", eolDate: "2025-08-31"},
			{cycle: "25.3", eolDate: "2027-03-31"},
		},
	},
	"memcached": {
		latest: "1.6",
		cycles: []eolCycle{
			{cycle: "1.4", eolDate: "2017-07-01"},
			{cycle: "1.5", eolDate: "2020-03-01"},
			{cycle: "1.6", eolDate: "2029-12-31"},
		},
	},
	"etcd": {
		latest: "3.5",
		cycles: []eolCycle{
			{cycle: "3.3", eolDate: "2021-06-30"},
			{cycle: "3.4", eolDate: "2025-06-30"},
			{cycle: "3.5", eolDate: "2027-12-31"},
			{cycle: "3.6", eolDate: "2029-12-31"},
		},
	},
	"zookeeper": {
		latest: "3.9",
		cycles: []eolCycle{
			{cycle: "3.5", eolDate: "2022-06-01"},
			{cycle: "3.6", eolDate: "2022-12-31"},
			{cycle: "3.7", eolDate: "2024-06-30"},
			{cycle: "3.8", eolDate: "2026-12-31"},
			{cycle: "3.9", eolDate: "2028-12-31"},
		},
	},
	"nats": {
		latest: "2.11",
		cycles: []eolCycle{
			{cycle: "2.8", eolDate: "2023-09-30"},
			{cycle: "2.9", eolDate: "2024-09-30"},
			{cycle: "2.10", eolDate: "2026-12-31"},
			{cycle: "2.11", eolDate: "2028-06-30"},
		},
	},
	"pulsar": {
		latest: "4.0 LTS",
		cycles: []eolCycle{
			{cycle: "2.10", eolDate: "2023-10-31"},
			{cycle: "2.11", eolDate: "2024-07-31"},
			{cycle: "3.0", eolDate: "2026-05-31"},
			{cycle: "4.0", eolDate: "2028-10-31"},
		},
	},
	"apache": {
		latest: "2.4",
		cycles: []eolCycle{
			{cycle: "2.2", eolDate: "2017-07-11"},
			{cycle: "2.4", eolDate: "2029-12-31"},
		},
	},
	"haproxy": {
		latest: "3.0 LTS",
		cycles: []eolCycle{
			{cycle: "2.4", eolDate: "2026-04-30"},
			{cycle: "2.6", eolDate: "2027-06-30"},
			{cycle: "2.8", eolDate: "2028-06-30"},
			{cycle: "3.0", eolDate: "2029-06-30"},
		},
	},
	"envoy": {
		latest: "1.33",
		cycles: []eolCycle{
			{cycle: "1.28", eolDate: "2024-10-18"},
			{cycle: "1.29", eolDate: "2025-01-14"},
			{cycle: "1.30", eolDate: "2025-04-17"},
			{cycle: "1.31", eolDate: "2025-07-31"},
			{cycle: "1.32", eolDate: "2026-10-31"},
			{cycle: "1.33", eolDate: "2027-06-30"},
		},
	},
	"traefik": {
		latest: "3.3",
		cycles: []eolCycle{
			{cycle: "1.7", eolDate: "2022-03-31"},
			{cycle: "2.10", eolDate: "2024-06-30"},
			{cycle: "2.11", eolDate: "2026-12-31"},
			{cycle: "3.3", eolDate: "2028-06-30"},
		},
	},
	"kong": {
		latest: "3.9",
		cycles: []eolCycle{
			{cycle: "2.8", eolDate: "2025-03-31"},
			{cycle: "3.4", eolDate: "2026-08-31"},
			{cycle: "3.9", eolDate: "2028-12-31"},
		},
	},
	"vault": {
		latest: "1.19",
		cycles: []eolCycle{
			{cycle: "1.14", eolDate: "2024-06-30"},
			{cycle: "1.15", eolDate: "2024-12-31"},
			{cycle: "1.16", eolDate: "2025-06-30"},
			{cycle: "1.17", eolDate: "2026-06-30"},
			{cycle: "1.18", eolDate: "2027-06-30"},
			{cycle: "1.19", eolDate: "2028-06-30"},
		},
	},
	"consul": {
		latest: "1.20",
		cycles: []eolCycle{
			{cycle: "1.16", eolDate: "2024-08-31"},
			{cycle: "1.17", eolDate: "2025-02-28"},
			{cycle: "1.18", eolDate: "2025-08-31"},
			{cycle: "1.19", eolDate: "2026-08-31"},
			{cycle: "1.20", eolDate: "2027-12-31"},
		},
	},
	"keycloak": {
		latest: "26",
		cycles: []eolCycle{
			{cycle: "21", eolDate: "2023-07-12"},
			{cycle: "22", eolDate: "2023-11-28"},
			{cycle: "23", eolDate: "2024-03-04"},
			{cycle: "24", eolDate: "2024-06-10"},
			{cycle: "25", eolDate: "2024-10-01"},
			{cycle: "26", eolDate: "2027-12-31"},
		},
	},
	"jenkins": {
		latest: "2.492 LTS",
		cycles: []eolCycle{
			{cycle: "2.387", eolDate: "2023-06-30"},
			{cycle: "2.414", eolDate: "2023-11-30"},
			{cycle: "2.440", eolDate: "2024-06-30"},
			{cycle: "2.479", eolDate: "2025-06-30"},
			{cycle: "2.492", eolDate: "2027-12-31"},
		},
	},
	"grafana": {
		latest: "11",
		cycles: []eolCycle{
			{cycle: "8", eolDate: "2023-05-31"},
			{cycle: "9", eolDate: "2024-05-31"},
			{cycle: "10", eolDate: "2025-05-31"},
			{cycle: "11", eolDate: "2027-12-31"},
		},
	},
	"prometheus": {
		latest: "3.2",
		cycles: []eolCycle{
			{cycle: "2.45", eolDate: "2024-07-14"},
			{cycle: "2.53", eolDate: "2025-07-31"},
			{cycle: "3.2", eolDate: "2028-06-30"},
		},
	},
	"kubernetes": {
		latest: "1.33",
		cycles: []eolCycle{
			{cycle: "1.27", eolDate: "2024-06-28"},
			{cycle: "1.28", eolDate: "2024-10-28"},
			{cycle: "1.29", eolDate: "2025-02-28"},
			{cycle: "1.30", eolDate: "2025-06-28"},
			{cycle: "1.31", eolDate: "2025-10-28"},
			{cycle: "1.32", eolDate: "2026-02-28"},
			{cycle: "1.33", eolDate: "2027-06-28"},
			{cycle: "1.34", eolDate: "2028-06-28"},
			{cycle: "1.35", eolDate: "2029-06-28"},
			{cycle: "1.36", eolDate: "2030-06-28"},
		},
	},
}

var reMajorMinor = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?`)

// EvaluateRuntimeEOL checks whether a discovered runtime+version is EOL, approaching EOL, or supported.
func EvaluateRuntimeEOL(runtimeName, version string, now time.Time) EOLInfo {
	key := strings.ToLower(strings.TrimSpace(runtimeName))
	switch key {
	case "kotlin", "scala":
		// Kotlin and Scala run on the JVM; runtime_version holds the JVM version
		key = "java"
	case "ibm mq", "mq":
		key = "ibm-mq"
	}
	return evaluateProductEOL(key, version, now)
}

// EvaluateOSEOL checks whether a host OS distro+version is EOL, approaching EOL, or supported.
func EvaluateOSEOL(distro, version string, now time.Time) EOLInfo {
	key := strings.ToLower(strings.TrimSpace(distro))
	switch {
	case strings.Contains(key, "redhat") || strings.Contains(key, "rhel") || strings.Contains(key, "centos") || strings.Contains(key, "rocky") || strings.Contains(key, "alma"):
		key = "rhel"
	case strings.Contains(key, "ubuntu"):
		key = "ubuntu"
	case strings.Contains(key, "debian"):
		key = "debian"
	case strings.Contains(key, "alpine"):
		key = "alpine"
	case strings.Contains(key, "z/os") || key == "zos" || strings.Contains(key, "ibm z/os"):
		key = "zos"
	case strings.Contains(key, "opensuse"):
		key = "opensuse"
	case strings.Contains(key, "sles") || strings.Contains(key, "suse"):
		key = "sles"
	case key == "ol" || strings.Contains(key, "oracle"):
		key = "oracle-linux"
	case strings.Contains(key, "aix"):
		key = "aix"
	case strings.Contains(key, "esxi"):
		key = "esxi"
	case strings.Contains(key, "vcenter"):
		key = "vcenter"
	case strings.Contains(key, "windows-server") || strings.Contains(key, "windows server"):
		key = "windows-server"
	}
	return evaluateProductEOL(key, version, now)
}

func evaluateProductEOL(productKey, version string, now time.Time) EOLInfo {
	eolCatalogMu.RLock()
	prod, ok := eolCatalog[productKey]
	eolCatalogMu.RUnlock()
	if !ok || strings.TrimSpace(version) == "" {
		return EOLInfo{Status: "unknown"}
	}

	m := reMajorMinor.FindStringSubmatch(strings.TrimSpace(version))
	if len(m) < 2 {
		return EOLInfo{Status: "unknown", LatestCycle: prod.latest}
	}
	major := m[1]
	majorMinor := major
	if len(m) >= 3 && m[2] != "" {
		majorMinor = major + "." + m[2]
	}
	majorMinorPatch := majorMinor
	if len(m) >= 4 && m[3] != "" {
		majorMinorPatch = majorMinor + "." + m[3]
	}

	// Match exact major.minor.patch first (e.g. 4.6.2, 4.7.2), then major.minor (e.g. 1.8, 3.8), then major (e.g. 18, 7)
	var matched *eolCycle
	for _, candidate := range []string{majorMinorPatch, majorMinor, major} {
		for i := range prod.cycles {
			if prod.cycles[i].cycle == candidate {
				matched = &prod.cycles[i]
				break
			}
		}
		if matched != nil {
			break
		}
	}
	if matched == nil {
		return EOLInfo{Status: "unknown", LatestCycle: prod.latest}
	}

	eolTime, err := time.Parse("2006-01-02", matched.eolDate)
	if err != nil {
		return EOLInfo{Status: "unknown", LatestCycle: prod.latest}
	}

	status := "supported"
	if now.After(eolTime) {
		status = "eol"
	} else if eolTime.Sub(now) <= 180*24*time.Hour {
		status = "approaching"
	}

	return EOLInfo{
		Status:      status,
		EOLDate:     matched.eolDate,
		Cycle:       matched.cycle,
		LatestCycle: prod.latest,
	}
}

// endoflifeAPISlug maps Karon product keys to official https://endoflife.date/api/<slug>.json slugs.
var endoflifeAPISlug = map[string]string{
	"postgres":      "postgresql",
	"mysql":         "mysql",
	"mariadb":       "mariadb",
	"mongodb":       "mongodb",
	"redis":         "redis",
	"kafka":         "apache-kafka",
	"rabbitmq":      "rabbitmq",
	"elasticsearch": "elasticsearch",
	"opensearch":    "opensearch",
	"cassandra":     "apache-cassandra",
	"haproxy":       "haproxy",
	"envoy":         "envoy",
	"nginx":         "nginx",
	"kubernetes":    "kubernetes",
	"nodejs":        "nodejs",
	"python":        "python",
	"go":            "go",
	"dotnet":        "dotnet",
	"php":           "php",
	"ruby":          "ruby",
}

// RefreshEOLCatalogFromAPI optionally refreshes Karon's in-memory EOL catalog from endoflife.date
// (or a custom mirror URL) using SSRF-safe HTTP reads. Failures are non-fatal so offline/air-gapped
// deployments retain full embedded EOL coverage.
func RefreshEOLCatalogFromAPI(ctx context.Context, baseURL string, products []string, client *http.Client) (updated int, err error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = "https://endoflife.date/api"
	}
	if err := validateHTTPURL(base); err != nil {
		return 0, err
	}
	if client == nil {
		client = newSafeOutboundHTTPClient(10 * time.Second)
	}
	if len(products) == 0 {
		for k := range endoflifeAPISlug {
			products = append(products, k)
		}
	}
	for _, prodKey := range products {
		slug := endoflifeAPISlug[prodKey]
		if slug == "" {
			slug = prodKey
		}
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/%s.json", base, slug), nil)
		if rerr != nil {
			continue
		}
		req.Header.Set("Accept", "application/json")
		resp, derr := client.Do(req)
		if derr != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			continue
		}
		var rows []struct {
			Cycle any `json:"cycle"`
			EOL   any `json:"eol"`
		}
		if json.Unmarshal(body, &rows) != nil || len(rows) == 0 {
			continue
		}
		var cycles []eolCycle
		latest := ""
		for _, r := range rows {
			cyc := strings.TrimSpace(fmt.Sprintf("%v", r.Cycle))
			if cyc == "" || cyc == "<nil>" {
				continue
			}
			if latest == "" {
				latest = cyc
			}
			switch ev := r.EOL.(type) {
			case string:
				if len(ev) == 10 {
					cycles = append(cycles, eolCycle{cycle: cyc, eolDate: ev})
				}
			case bool:
				if !ev {
					// Active cycle without fixed EOL date yet
					cycles = append(cycles, eolCycle{cycle: cyc, eolDate: "2030-12-31"})
				}
			}
		}
		if len(cycles) > 0 {
			eolCatalogMu.Lock()
			prev := eolCatalog[prodKey]
			if latest == "" {
				latest = prev.latest
			}
			eolCatalog[prodKey] = eolProduct{latest: latest, cycles: cycles}
			eolCatalogMu.Unlock()
			updated++
		}
	}
	return updated, nil
}
