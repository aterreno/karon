#!/usr/bin/env python3
"""
Lightweight IBM z/OSMF REST API simulator for local Karon mainframe E2E testing.
Implements:
  - GET /zosmf/info
  - GET /zosmf/restjobs/jobs
  - GET /zosmf/swmgmt/swi
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = int(os.environ.get("ZOSMF_PORT", "10443"))


class ZOSMFHandler(BaseHTTPRequestHandler):
    def _send_json(self, payload, status=200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/zosmf/info":
            self._send_json(
                {
                    "zos_version": "04.28.00",
                    "zos_hostname": "LPAR-EMU-Z15.lab.internal",
                    "zosmf_hostname": "zosmf-emu.lab.internal",
                    "zosmf_full_version": "2.4.0",
                    "lpar_name": "LPAR-EMU-Z15",
                    "cpus": 8,
                    "memory_mb": 65536,
                }
            )
            return

        if path == "/zosmf/restjobs/jobs":
            self._send_json(
                [
                    {
                        "jobname": "CICSE1",
                        "jobid": "STC05101",
                        "owner": "CICSUSER",
                        "type": "STC",
                        "status": "ACTIVE",
                        "subsystem": "JES2",
                        "exec-system": "LPAR-EMU-Z15",
                        "runtime": "cics",
                        "runtime_version": "5.5.0",
                        "framework": "CICS Transaction Server",
                        "served_dir": "SYS1.CICS55.LOADLIB",
                        "deployed_at": "2020-11-12T00:00:00Z",
                        "listening_port": 3270,
                    },
                    {
                        "jobname": "COBBILL",
                        "jobid": "JOB05144",
                        "owner": "BATCHUSR",
                        "type": "JOB",
                        "status": "ACTIVE",
                        "subsystem": "JES2",
                        "exec-system": "LPAR-EMU-Z15",
                        "runtime": "cobol",
                        "runtime_version": "6.2.0",
                        "framework": "IBM Enterprise COBOL",
                        "served_dir": "PROD.BILLING.COBOL.LOAD",
                        "deployed_at": "2021-04-03T00:00:00Z",
                    },
                    {
                        "jobname": "DSN2MSTR",
                        "jobid": "STC05180",
                        "owner": "DB2USR",
                        "type": "STC",
                        "status": "ACTIVE",
                        "subsystem": "JES2",
                        "exec-system": "LPAR-EMU-Z15",
                        "runtime": "db2",
                        "runtime_version": "12.1.500",
                        "framework": "IBM Db2 for z/OS",
                        "served_dir": "DSN2.SDSNLOAD",
                        "deployed_at": "2022-06-15T00:00:00Z",
                        "listening_port": 446,
                    },
                    {
                        "jobname": "CSQ1MSTR",
                        "jobid": "STC05210",
                        "owner": "MQMUSR",
                        "type": "STC",
                        "status": "ACTIVE",
                        "subsystem": "JES2",
                        "exec-system": "LPAR-EMU-Z15",
                        "runtime": "ibm-mq",
                        "runtime_version": "9.3.0",
                        "framework": "IBM MQ for z/OS",
                        "served_dir": "CSQ9.SCSQAUTH",
                        "deployed_at": "2023-09-20T00:00:00Z",
                        "listening_port": 1414,
                    },
                    {
                        "jobname": "BBGZEMU1",
                        "jobid": "STC05299",
                        "owner": "WLPUSER",
                        "type": "STC",
                        "status": "ACTIVE",
                        "subsystem": "JES2",
                        "exec-system": "LPAR-EMU-Z15",
                        "runtime": "java",
                        "runtime_version": "11.0.20",
                        "framework": "WebSphere Liberty on z/OS",
                        "served_dir": "/u/liberty/servers/billing-api",
                        "deployed_at": "2023-02-10T00:00:00Z",
                        "listening_port": 9444,
                    },
                ]
            )
            return

        if path == "/zosmf/swmgmt/swi":
            self._send_json(
                {
                    "swilist": [
                        {
                            "name": "ZOS24-GLOBAL-CSI",
                            "system": "LPAR-EMU-Z15",
                            "description": "Emulated z/OS 2.4 SMP/E Global CSI",
                            "products": [
                                {
                                    "prodname": "IBM CICS Transaction Server",
                                    "prodid": "5655-Y04",
                                    "version": "5.5.0",
                                    "purl": "pkg:generic/ibm/cics-ts@5.5.0",
                                    "ecosystem": "IBM-SMP/E",
                                    "source_dir": "SYS1.CICS55.LOADLIB",
                                },
                                {
                                    "prodname": "IBM Enterprise COBOL for z/OS",
                                    "prodid": "5655-EC6",
                                    "version": "6.2.0",
                                    "purl": "pkg:generic/ibm/enterprise-cobol@6.2.0",
                                    "ecosystem": "IBM-SMP/E",
                                    "source_dir": "PROD.BILLING.COBOL.LOAD",
                                },
                                {
                                    "prodname": "IBM Db2 for z/OS",
                                    "prodid": "5650-DB2",
                                    "version": "12.1.500",
                                    "purl": "pkg:generic/ibm/db2-zos@12.1.500",
                                    "ecosystem": "IBM-SMP/E",
                                    "source_dir": "DSN2.SDSNLOAD",
                                },
                                {
                                    "prodname": "io.netty:netty-codec-http2",
                                    "prodid": "USS-WLP",
                                    "version": "4.1.97.Final",
                                    "purl": "pkg:maven/io.netty/netty-codec-http2@4.1.97.Final",
                                    "ecosystem": "Maven",
                                    "source_dir": "/u/liberty/servers/billing-api",
                                },
                            ],
                        }
                    ]
                }
            )
            return

        self._send_json({"error": "not found"}, status=404)

    def log_message(self, fmt, *args):
        print(f"[zosmf-sim] {self.address_string()} - {fmt % args}", flush=True)


if __name__ == "__main__":
    print(f"[zosmf-sim] IBM z/OSMF REST API emulator listening on :{PORT}", flush=True)
    HTTPServer(("0.0.0.0", PORT), ZOSMFHandler).serve_forever()
