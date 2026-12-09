"""Stand-in receivers for the demo's integrations, on this computer only.

A syslog listener (UDP) plays the SOC's SIEM and an HTTP endpoint plays the
ticketing system a webhook feeds. They accept what pyscan sends, count it and
keep nothing, so the SIEM and Webhooks displays show deliveries that went
somewhere instead of an empty list.

    python demo/receivers.py [SYSLOG_PORT] [HTTP_PORT]
"""

from __future__ import annotations

import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Syslog(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        pass  # received; nothing to keep


class Tickets(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 (the stdlib's name)
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(204)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass


def main(syslog_port: int, http_port: int) -> None:
    udp = socketserver.ThreadingUDPServer(("127.0.0.1", syslog_port), Syslog)
    threading.Thread(target=udp.serve_forever, daemon=True).start()
    print(f"syslog on udp://127.0.0.1:{syslog_port}, webhooks on http://127.0.0.1:{http_port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", http_port), Tickets).serve_forever()


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 5514, int(sys.argv[2]) if len(sys.argv) > 2 else 8799)
