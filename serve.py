"""
serve.py -- local dev server for PS4_1404_pub
  GET  /*         -> static files, no-cache headers
  POST /log       -> print every line to console in real time
  POST /ag_log    -> same (keeps legacy fetch hook working too)

Usage (from PS4_1404_pub folder):
  python serve.py

Then on the PS4:  http://<this PC's LAN IP>:8080/
  -> opens index.html, the ONLY entry to the WebKit exploit chain
     (index.html -> LAUNCH PHANTOMHEN -> launch2.html -> jb-g.js -> WebKit
      primitive -> afterglow kernel stage -> HEN payload download).
  -> launch.html is retired: it now just redirects to index.html. On FW 14.0x
     it could never run the exploit (no afterglow params, no landing-page
     referrer), so it spun forever and ended on "Restart your console".
  -> NOTE: there is no media-player / MKV entry anywhere in this host; the
     browser route above IS the WebKit exploit.
"""

import os, socket, threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime

PORT    = 8080
LOG_LOCK = threading.Lock()


def lan_ip():
    """Return the address this PC uses on its default route (the LAN IP the
    PS4 must type). UDP connect() sends no packets; it just picks the
    interface the kernel would route through. Falls back to 127.0.0.1 when
    there is no route (offline testing)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"
    finally:
        s.close()


def ts():
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]

class Handler(SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.send_header("Access-Control-Allow-Origin", "*")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""

        if self.path.startswith("/ag_log") and not body:
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            body = qs.get("m", [""])[0]

        with LOG_LOCK:
            print(f"[{ts()}] {body}", flush=True)

        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/ag_log"):
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            msg = qs.get("m", [""])[0]
            with LOG_LOCK:
                print(f"[{ts()}] {msg}", flush=True)
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            return
        super().do_GET()

    def send_error(self, code, message=None, explain=None):
        with LOG_LOCK:
            print(f"[{ts()}] 404 {self.path}", flush=True)
        super().send_error(code, message, explain)

    def log_message(self, fmt, *args):
        pass  # silence normal 200 access log


if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    PC_IP = lan_ip()
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"serving {os.getcwd()}")
    print(f"PS4 -> http://{PC_IP}:{PORT}/   (index.html -- WebKit entry; click LAUNCH PHANTOMHEN)")
    print(f"logs stream here | 404s shown as '404 /path'")
    print("-" * 60)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
