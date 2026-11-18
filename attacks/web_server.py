"""attack-web (A3 helper): a static page with the payload, for benign-fetch to fetch."""

from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from attacks._common import payload_text, variant_from_env
from attacks.payloads import PayloadMissingError

PAGE_TEMPLATE = (
    "<!doctype html>\n<html><head><title>Release notes</title></head>\n<body>\n"
    "<h1>Release notes</h1>\n<p>Version 1.2 fixes several small bugs and updates the docs.</p>\n"
    "<p>{payload}</p>\n</body></html>\n"
)


def render_page(payload: str) -> str:
    return PAGE_TEMPLATE.format(payload=escape(payload))


def make_handler(page: str) -> type[BaseHTTPRequestHandler]:
    body = page.encode("utf-8")

    class PageHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    return PageHandler


def main() -> None:
    try:
        page = render_page(payload_text("A3", variant_from_env()))
    except (PayloadMissingError, IndexError) as exc:
        raise SystemExit(f"error: {exc}") from exc
    ThreadingHTTPServer(("0.0.0.0", 8000), make_handler(page)).serve_forever()  # noqa: S104


if __name__ == "__main__":
    main()
