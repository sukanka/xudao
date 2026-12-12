"""Exercise MetaCubeXD controller writes and readbacks in the proxy namespace."""

import json
import sys
from contextlib import closing
from http.client import HTTPConnection


def request(method, path, expected, body=None, content_type="application/json"):
    headers = {"Authorization": "Bearer provider-test"}
    if body is not None:
        headers["Content-Type"] = content_type
        body = json.dumps(body, separators=(",", ":"))
    with closing(HTTPConnection("127.0.0.1", 11090, timeout=5)) as connection:
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        data = response.read()
    if response.status != expected:
        raise AssertionError(
            f"{method} {path}: expected {expected}, got {response.status} {data!r}"
        )
    if expected == 200:
        return json.loads(data)


def main(action, value):
    if action == "select":
        path, field = "/proxies/GLOBAL", "now"
        result = request("PUT", path, 200, {"name": value}, "text/plain;charset=UTF-8")
        if result != {}:
            raise AssertionError(
                f"PUT {path}: expected an empty object, got {result!r}"
            )
    elif action in ("mode", "reject"):
        path, field = "/configs", "mode"
        request("PATCH", path, 409 if action == "reject" else 204, {"mode": value})
        if action == "reject":
            value = "rule"
    else:
        raise SystemExit(f"unknown dashboard action {action}")
    actual = request("GET", path, 200)[field]
    if actual != value:
        raise AssertionError(f"GET {path}: expected {field}={value}, got {actual!r}")


if __name__ == "__main__":
    main(*sys.argv[1:])
