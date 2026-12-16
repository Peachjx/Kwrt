#!/usr/bin/python3
# Local captive-portal probe responder.
# Returns standards-compliant responses so devices stop reporting "no internet".
import http.server
import socketserver

PORT = 18080

RESPONSES = {
    "/generate_204": (204, b"", "text/plain"),
    "/gen_204": (204, b"", "text/plain"),
    "/hotspot-detect.html": (200, b"<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>", "text/html"),
    "/connecttest.txt": (200, b"Microsoft Connect Test", "text/plain"),
    "/ncsi.txt": (200, b"Microsoft NCSI", "text/plain"),
}

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _respond(self):
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        code, body, ctype = RESPONSES.get(path, (204, b"", "text/plain"))
        self.send_response(code)
        if code == 204:
            self.send_header("Content-Length", "0")
        else:
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _respond
    do_HEAD = _respond

    def log_message(self, fmt, *args):
        pass

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
