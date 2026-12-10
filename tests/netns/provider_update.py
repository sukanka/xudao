"""Exercise the provider transaction inside the eBPF harness's proxy namespace."""

from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sys
from threading import Thread


BODY = b"IP-CIDR,198.51.100.2/32\n"


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        assert self.path == "/rules"
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)


def controller(method):
    connection = HTTPConnection("127.0.0.1", 11090, timeout=5)
    try:
        connection.request(method, "/providers/rules/live", headers={"Authorization": "Bearer provider-test"})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def main(cache, accept):
    with HTTPServer(("127.0.0.1", 11091), Origin) as origin:
        origin.timeout = 5
        serving = Thread(target=origin.handle_request)
        serving.start()
        status, body = controller("PUT")
        serving.join()
    if accept:
        assert (status, body) == (204, b""), (status, body)
        assert cache.read_bytes() == BODY
    else:
        assert status == 500, (status, body)
        assert json.loads(body)["code"] == "provider-generation-rejected"
        assert cache.read_bytes() == b""
    status, metadata = controller("GET")
    assert status == 200 and json.loads(metadata)["ruleCount"] == int(accept), metadata


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2] == "accept")
