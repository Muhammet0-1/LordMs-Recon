"""Fake ProjectDiscovery tools for offline tests.

Each fake records its argv and stdin to ``calls.jsonl`` and prints canned output,
so tests can assert exactly what would have been sent to the network.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"

SCRIPT = r'''#!{python}
import json, os, sys
argv = sys.argv[1:]
if argv == ["-version"]:
    sys.stderr.write("projectdiscovery.io\n[INF] Current Version: v9.9.9-fake\n")
    raise SystemExit(0)
stdin = "" if sys.stdin.isatty() else sys.stdin.read()
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"tool": "{logname}", "argv": argv, "stdin": stdin}}) + "\n")
canned = os.environ.get("FAKE_{env}")
if canned:
    data = open(canned, encoding="utf-8").read()
    if "{name}" == "nuclei" and "-o" in argv:
        open(argv[argv.index("-o") + 1], "w", encoding="utf-8").write(data)
    else:
        sys.stdout.write(data)
raise SystemExit(int(os.environ.get("FAKE_{env}_EXIT", "0")))
'''

IMPOSTOR = r'''#!{python}
import sys
print("httpx (python client) 0.28")
'''


class FakeTools:
    """Context manager that puts fake tools first on PATH."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "calls.jsonl"
        self._env_backup: dict[str, str | None] = {}
        for name, env in (("subfinder", "SUBFINDER"), ("httpx-pd", "HTTPX"), ("nuclei", "NUCLEI")):
            self._write(name, SCRIPT.format(python=sys.executable, name=name, env=env, logname=env.lower()))

    def _write(self, name: str, text: str) -> Path:
        path = self.bin / name
        path.write_text(text, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def impostor(self, name: str) -> Path:
        return self._write(name, IMPOSTOR.format(python=sys.executable))

    def output(self, tool: str, text: str, exit_code: int = 0) -> None:
        path = self.root / f"{tool}.out"
        path.write_text(text, encoding="utf-8")
        self._set(f"FAKE_{tool.upper()}", str(path))
        self._set(f"FAKE_{tool.upper()}_EXIT", str(exit_code))

    def calls(self, tool: str | None = None) -> list[dict]:
        if not self.log.exists():
            return []
        rows = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines() if line]
        return [row for row in rows if tool is None or row["tool"] == tool]

    def _set(self, key: str, value: str) -> None:
        self._env_backup.setdefault(key, os.environ.get(key))
        os.environ[key] = value

    def __enter__(self) -> "FakeTools":
        self._set("PATH", f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}")
        self._set("FAKE_LOG", str(self.log))
        return self

    def __exit__(self, *exc) -> None:
        for key, value in self._env_backup.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self._tmp.cleanup()


def httpx_line(url: str, **fields) -> str:
    record = {"url": url, "status_code": 200, "title": "", "content_length": 100}
    record.update(fields)
    return json.dumps(record)
