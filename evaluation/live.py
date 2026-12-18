"""Read-only lab dashboard. Bind only to IPv4 loopback and refresh on demand."""
import argparse
import time
from wsgiref.simple_server import make_server

from evaluation.dashboard import render_dashboard
from evaluation.evaluate import compute_metrics, in_scope
from evaluation.evidence.provenance import read_history
from evaluation.monitoring.operations import PROBES, collect


def snapshot(table, metadata, since, operations=None, check=None):
    cases, runs = in_scope(*read_history(table), since)
    if check:
        check(cases)
    metrics = compute_metrics(cases, runs, metadata)
    metrics["scope"]["since"] = since
    if operations:
        metrics["operations"] = operations()
    return render_dashboard(metrics, live=True)


def application(port, load):
    cached, expires = None, 0

    def app(env, start):
        nonlocal cached, expires

        def send(code, body):
            start(code, [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"),
                         ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"),
                         ("Cross-Origin-Resource-Policy", "same-origin"), ("Referrer-Policy", "no-referrer")])
            return [body]

        host = f"127.0.0.1:{port}"
        if env.get("HTTP_HOST") != host or env.get("HTTP_ORIGIN", "http://" + host) != "http://" + host:
            return send("403 Forbidden", b"Forbidden")
        if env["REQUEST_METHOD"] != "GET":
            return send("405 Method Not Allowed", b"GET only")
        if env["PATH_INFO"] != "/" or env.get("QUERY_STRING"):
            return send("404 Not Found", b"Not found")
        if time.monotonic() >= expires or cached is None:
            try:
                cached = load().encode("utf-8")
            except Exception as exc:
                print(f"Dashboard refresh failed ({type(exc).__name__})", flush=True)
                return send("503 Service Unavailable", "Không đọc được dữ liệu. Hãy thử tải lại.".encode())
            expires = time.monotonic() + 25
        return send("200 OK", cached)

    return app


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--since")
    args = parser.parse_args()
    in_scope([], [], args.since)
    from siemsoar import aws
    from siemsoar.config import settings
    from siemsoar.storage.store import CaseStore

    from evaluation.evidence.source_check import reader
    from tools.rulesctl import load_metadata
    table, metadata = CaseStore().table, load_metadata()
    clients = {name: aws.fast_client(name) for name in PROBES}
    cached, expires = None, 0

    def operations():
        nonlocal cached, expires
        if time.monotonic() >= expires or cached is None:
            cached = collect(clients, settings().name_prefix)
            expires = time.monotonic() + 120
        return cached

    check = reader(aws.fast_client('s3'), settings().evidence_bucket) if settings().evidence_bucket else None
    app = application(args.port, lambda: snapshot(table, metadata, args.since, operations, check))
    with make_server("127.0.0.1", args.port, app) as server:
        print(f"http://127.0.0.1:{args.port}/", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
