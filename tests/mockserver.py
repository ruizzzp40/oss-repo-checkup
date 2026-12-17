"""本地 HTTP mock server：真实 socket 上脚本化 200/304/202/403/422/429/5xx 与限流头，用来测客户端的协议级行为。"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

T0 = 1_800_000_000


def rl(used, limit=5000, reset=T0 + 3600, resource="core"):
    return {"x-ratelimit-resource": resource, "x-ratelimit-limit": str(limit), "x-ratelimit-used": str(used),
            "x-ratelimit-remaining": str(limit - used), "x-ratelimit-reset": str(reset)}


class MockServer:
    def __init__(self):
        self.scripts = {}   # path -> list of (status, headers, body) 或 callable(req_headers)->(status, headers, body)
        self.log = []       # (path, headers dict)
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                path = self.path.split("?")[0]
                outer.log.append((path, {k.lower(): v for k, v in self.headers.items()}))
                seq = outer.scripts.get(path)
                if seq is None:
                    status, headers, body = 404, {}, {"message": "Not Found"}
                else:
                    n = sum(1 for p, _ in outer.log if p == path) - 1
                    item = seq(self.headers) if callable(seq) else seq[min(n, len(seq) - 1)]
                    status, headers, body = item
                data = body if isinstance(body, str) else json.dumps(body)
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/json" if not isinstance(body, str) else "text/plain")
                self.send_header("Content-Length", str(len(data.encode())))
                self.end_headers()
                if status != 304:
                    self.wfile.write(data.encode())

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def script(self, path, *responses):
        self.scripts[path] = list(responses)

    def hits(self, path):
        return sum(1 for p, _ in self.log if p == path)

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
