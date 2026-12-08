"""Multithreaded HTTP API server for customs declaration streaming sessions."""

from __future__ import annotations

import base64
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
from typing import Any, Dict, Tuple

from customs_decl_stream.customs_journal import OptimisticLockError
from customs_decl_stream.runtime import CustomsStreamRuntime

_FEED_PATH_RE = re.compile(r"^/api/v1/declarations/([^/]+)/feed$")
_CANCEL_PATH_RE = re.compile(r"^/api/v1/declarations/([^/]+)/cancel$")
_SUMMARY_PATH_RE = re.compile(r"^/api/v1/declarations/([^/]+)/summary$")

ROUTES_CATALOG = [
    {"method": "GET", "path": "/healthz", "description": "Service and WAL journal health probe"},
    {"method": "GET", "path": "/routes", "description": "Available HTTP API endpoints"},
    {"method": "POST", "path": "/api/v1/declarations/open", "description": "Open a port declaration streaming session"},
    {"method": "POST", "path": "/api/v1/declarations/<id>/feed", "description": "Feed raw UTF-8 or base64 chunk bytes into session"},
    {"method": "POST", "path": "/api/v1/declarations/<id>/cancel", "description": "Cancel session and isolate partial frames"},
    {"method": "GET", "path": "/api/v1/declarations/<id>/summary", "description": "Inspect committed items, offsets, embargo receipts, and quarantine entries"},
    {"method": "POST", "path": "/api/v1/tariff/versions", "description": "Publish a new tariff/embargo rule version with optimistic locking"},
]


class CustomsHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        runtime: CustomsStreamRuntime,
    ) -> None:
        self.runtime = runtime
        super().__init__(server_address, CustomsRequestHandler)


class CustomsRequestHandler(BaseHTTPRequestHandler):
    server: CustomsHTTPServer

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._send_json(HTTPStatus.OK, self.server.runtime.health_status())
            return
        if path == "/routes":
            self._send_json(HTTPStatus.OK, {"routes": ROUTES_CATALOG})
            return

        match = _SUMMARY_PATH_RE.match(path)
        if match:
            session_id = match.group(1)
            try:
                summary = self.server.runtime.get_session_summary(session_id)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "SESSION_NOT_FOUND", "detail": str(exc)})
                return
            self._send_json(HTTPStatus.OK, summary)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "path": path})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_JSON", "detail": str(exc)})
            return

        if path == "/api/v1/declarations/open":
            self._handle_open(body)
            return

        if path == "/api/v1/tariff/versions":
            self._handle_publish_tariff(body)
            return

        feed_match = _FEED_PATH_RE.match(path)
        if feed_match:
            self._handle_feed(feed_match.group(1), body)
            return

        cancel_match = _CANCEL_PATH_RE.match(path)
        if cancel_match:
            self._handle_cancel(cancel_match.group(1), body)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "path": path})

    def _handle_open(self, body: Dict[str, Any]) -> None:
        port_code = str(body.get("port_code") or "").strip()
        if not port_code:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "MISSING_PORT_CODE", "detail": "port_code is required"})
            return
        try:
            cp = self.server.runtime.open_session(
                port_code=port_code,
                session_id=body.get("session_id"),
                screening_mode=body.get("screening_mode"),
                tariff_version=body.get("tariff_version"),
                strict_version_match=body.get("strict_version_match"),
            )
        except OptimisticLockError as exc:
            self._send_json(HTTPStatus.CONFLICT, {"error": exc.code.value, "detail": str(exc)})
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_REQUEST", "detail": str(exc)})
            return
        self._send_json(HTTPStatus.CREATED, {"session": cp.to_dict()})

    def _handle_feed(self, session_id: str, body: Dict[str, Any]) -> None:
        eof = bool(body.get("eof", False))
        if "chunk_b64" in body and body["chunk_b64"] is not None:
            try:
                raw_bytes = base64.b64decode(str(body["chunk_b64"]), validate=True)
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_BASE64", "detail": str(exc)})
                return
        elif "chunk_text" in body and body["chunk_text"] is not None:
            raw_bytes = str(body["chunk_text"]).encode("utf-8")
        else:
            raw_bytes = b""

        try:
            result = self.server.runtime.feed_chunk(session_id, raw_bytes, eof=eof)
        except KeyError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "SESSION_NOT_FOUND", "detail": str(exc)})
            return
        except OptimisticLockError as exc:
            self._send_json(HTTPStatus.CONFLICT, {"error": exc.code.value, "detail": str(exc)})
            return
        self._send_json(HTTPStatus.OK, result)

    def _handle_cancel(self, session_id: str, body: Dict[str, Any]) -> None:
        reason = str(body.get("reason") or "api_cancelled")
        try:
            result = self.server.runtime.cancel_session(session_id, reason=reason)
        except KeyError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "SESSION_NOT_FOUND", "detail": str(exc)})
            return
        self._send_json(HTTPStatus.OK, result)

    def _handle_publish_tariff(self, body: Dict[str, Any]) -> None:
        version = str(body.get("version") or "").strip()
        if not version:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "MISSING_VERSION", "detail": "version is required"})
            return
        if "expected_revision" not in body:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "MISSING_EXPECTED_REVISION", "detail": "expected_revision is required"},
            )
            return
        try:
            ruleset = self.server.runtime.publish_tariff_version(
                version=version,
                expected_revision=int(body["expected_revision"]),
                embargo_hs_prefixes=list(body.get("embargo_hs_prefixes") or ()),
                sanctioned_origins=list(body.get("sanctioned_origins") or ()),
                dual_use_hs_prefixes=list(body.get("dual_use_hs_prefixes") or ()),
                dual_use_value_threshold_usd=str(body.get("dual_use_value_threshold_usd", "25000.00")),
            )
        except OptimisticLockError as exc:
            self._send_json(
                HTTPStatus.CONFLICT,
                {
                    "error": exc.code.value,
                    "expected_revision": exc.expected_revision,
                    "actual_revision": exc.actual_revision,
                    "detail": str(exc),
                },
            )
            return
        except (TypeError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_TARIFF_PAYLOAD", "detail": str(exc)})
            return
        self._send_json(HTTPStatus.CREATED, {"tariff_ruleset": ruleset.to_dict()})

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object")
        return parsed

    def _send_json(self, status: HTTPStatus, payload: Dict[str, Any]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def create_http_server(
    host: str,
    port: int,
    *,
    runtime: CustomsStreamRuntime | None = None,
) -> CustomsHTTPServer:
    rt = runtime or CustomsStreamRuntime()
    return CustomsHTTPServer((host, port), rt)
