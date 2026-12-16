"""Private, stateless PDF extraction service. Accept bytes only, never paths or URLs."""
import json
import os
import re
import subprocess
import tempfile
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

MAX_INPUT = 25 * 1024 * 1024
MAX_PAGES = 100
MAX_TEXT = 2 * 1024 * 1024
LANGUAGES = os.environ.get("OCR_LANGUAGES", "eng")


def extract(data):
    deadline = time.monotonic() + 105
    with tempfile.TemporaryDirectory() as tmp:
        def run(*argv):
            return subprocess.run(
                argv, cwd=tmp, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=max(0.1, min(30, deadline - time.monotonic())),
                env={"PATH": os.environ["PATH"], "LC_ALL": "C", "OMP_THREAD_LIMIT": "1"},
            ).stdout

        Path(tmp, "file.pdf").write_bytes(data)
        info = run("pdfinfo", "file.pdf")
        count = int(re.search(rb"^Pages:\s+(\d+)\s*$", info, re.M).group(1))
        if not 1 <= count <= MAX_PAGES:
            raise ValueError("unsupported page count")
        pages = []
        total = 0
        for page in range(1, count + 1):
            args = ["-f", str(page), "-l", str(page)]
            text = run("pdftotext", *args, "-enc", "UTF-8", "file.pdf", "-")
            if not text.strip():
                run("pdftoppm", *args, "-singlefile", "-scale-to", "2400", "-gray", "file.pdf", "scan")
                text = run("tesseract", "scan.pgm", "stdout", "-l", LANGUAGES)
            total += len(text)
            if total > MAX_TEXT:
                raise ValueError("unsupported document size")
            pages.append(" ".join(text.decode("utf-8", errors="replace").replace("\0", "").split()))
        return pages


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        self.connection.settimeout(15)
        if self.path != "/extract" or self.headers.get_content_type() != "application/pdf":
            return self.send_error(400)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= MAX_INPUT:
                return self.send_error(413)
            data = self.rfile.read(size)
            if len(data) != size or not data.startswith(b"%PDF-"):
                return self.send_error(422)
            body = json.dumps(extract(data), ensure_ascii=False).encode()
        except (OSError, ValueError, AttributeError, subprocess.SubprocessError):
            return self.send_error(422)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8092), Handler).serve_forever()
