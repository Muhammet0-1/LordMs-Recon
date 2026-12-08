"""Read-only local report server (standard library only, loopback only)."""

from __future__ import annotations

import functools
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SERVED = {"/", "/report.html", "/report.json", "/review-queue.md", "/run.json", "/SHA256SUMS"}


class ReportHandler(SimpleHTTPRequestHandler):
    """Serves only the fixed report files of one run folder."""

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        path = self.path.split("?", 1)[0]
        if path not in SERVED:
            self.send_error(404, "Not served")
            return
        if path == "/":
            self.path = "/report.html"
        super().do_GET()

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def list_directory(self, path):  # never list folders
        self.send_error(404, "Not served")
        return None

    def log_message(self, format: str, *args) -> None:  # keep stdout clean
        return


def make_server(folder: Path, port: int) -> ThreadingHTTPServer:
    if not (folder / "report.html").is_file():
        raise RuntimeError(f"No report.html in {folder}")
    handler = functools.partial(ReportHandler, directory=str(folder))
    return ThreadingHTTPServer(("127.0.0.1", port), handler)


def launch_dashboard(folder: Path, port: int = 5000) -> None:
    server = make_server(folder, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
