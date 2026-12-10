from http.server import HTTPServer, SimpleHTTPRequestHandler
from ssl import SSLContext, PROTOCOL_TLS_SERVER
import os, socket

os.chdir(os.path.dirname(os.path.abspath(__file__)))

class Handler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        print(f"[{self.client_address[0]}] {format % args}")

    def end_headers(self):
        self.send_header('Cache-Control', 'no-store, no-cache, must-revalidate')
        self.send_header('Pragma', 'no-cache')
        self.send_header('Expires', '0')
        super().end_headers()

context = SSLContext(PROTOCOL_TLS_SERVER)
context.load_cert_chain('localhost.pem')
PORT = 9443
httpd = HTTPServer(('0.0.0.0', PORT), Handler)
httpd.socket = context.wrap_socket(httpd.socket, server_side=True)

hostname = socket.gethostname()
try:
    local_ip = socket.gethostbyname(hostname)
except:
    local_ip = "192.168.1.171"

print(f"=== wobkot server running ===")
print(f"PS4 browser URL: https://{local_ip}:{PORT}")
print(f"Or try:         https://192.168.1.171:{PORT}")
print(f"Press Ctrl+C to stop")
httpd.serve_forever()
