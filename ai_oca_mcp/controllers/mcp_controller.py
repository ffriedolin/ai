# Copyright 2026 Dixmit, Franz Fiedl
# License AGPL-3.0 or later (https://www.gnu.org/licenses/agpl).

import json
import re

from odoo import SUPERUSER_ID, api, http
from odoo.http import Response, request

PROTOCOL_VERSIONS = ("2025-03-26", "2025-06-18", "2025-11-25")
MAX_REQUEST_BYTES = 1024 * 1024


class McpController(http.Controller):
    def _json_response(self, data, status=200):
        return Response(
            json.dumps(data),
            status=status,
            content_type="application/json",
            headers={"Cache-Control": "no-store"},
        )

    def _error(self, code, message, request_id=None, status=200):
        return self._json_response(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": code, "message": message},
            },
            status=status,
        )

    def _check_origin(self, env):
        """Reject browser calls coming from an unexpected origin."""
        origin = request.httprequest.headers.get("Origin")
        if not origin:
            return None
        config = env["ir.config_parameter"]
        origins = {
            value.strip().rstrip("/")
            for value in config.get_param("ai_oca_mcp.allowed_origins", "").split(",")
            if value.strip()
        }
        origins.add(config.get_param("web.base.url", "").rstrip("/"))
        if origin.rstrip("/") not in origins:
            return self._error(-32000, "Origin forbidden", status=403)
        return None

    def _authenticate(self, env, key):
        """Return the identifier of the access key used by this request."""
        match = re.fullmatch(
            r"Bearer\s+(\S+)",
            request.httprequest.headers.get("Authorization", ""),
            flags=re.IGNORECASE,
        )
        if not match:
            return False
        key_id, _expiration = env["mcp.server.key"]._get_mcp_server_by_key(
            key, match.group(1)
        )
        return key_id

    def _check_transport(self):
        """Validate the HTTP envelope before any payload is read."""
        httprequest = request.httprequest
        if httprequest.method != "POST":
            # Stateless JSON transport: no SSE stream or session to terminate.
            response = Response(status=405)
            response.headers["Allow"] = "POST"
            return response
        if httprequest.mimetype != "application/json":
            return self._error(
                -32600, "Content-Type must be application/json", status=415
            )
        # Odoo 15 wraps werkzeug requests and does not expose the raw stream,
        # so the body is bounded by its announced and by its real length.
        if httprequest.content_length is None:
            return self._error(-32600, "Content-Length required", status=411)
        if httprequest.content_length > MAX_REQUEST_BYTES:
            return self._error(-32600, "Request too large", status=413)
        return None

    def _check_payload(self, payload):
        """Validate the JSON-RPC envelope of a parsed request body."""
        if not isinstance(payload, dict):
            return self._error(-32600, "Invalid request", status=400)
        request_id = payload.get("id")
        has_invalid_id = "id" in payload and (
            isinstance(request_id, bool) or not isinstance(request_id, (str, int))
        )
        if (
            payload.get("jsonrpc") != "2.0"
            or not isinstance(payload.get("method"), str)
            or not payload["method"]
            or has_invalid_id
        ):
            return self._error(-32600, "Invalid request", status=400)
        if not isinstance(payload.get("params", {}), dict):
            return self._error(-32602, "Invalid params", request_id, status=400)
        protocol = request.httprequest.headers.get("MCP-Protocol-Version")
        if protocol and protocol not in PROTOCOL_VERSIONS:
            return self._error(
                -32602, "Unsupported protocol version", request_id, status=400
            )
        return None

    def _get_access_key(self, env, key_id):
        """Return the access key bound to the environment of its own user."""
        access_key = env["mcp.server.key"].browse(key_id)
        user = access_key.user_id
        allowed_models = access_key.server_id.allowed_model_ids.mapped("model")
        return (
            access_key.with_user(user)
            .sudo(False)
            .with_context(
                lang=user.lang,
                tz=user.tz,
                allowed_company_ids=[user.company_id.id],
                ai_mcp_allowed_models=allowed_models,
            )
        )

    def _initialize(self, payload):
        requested = payload.get("params", {}).get("protocolVersion")
        protocol = (
            requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[-1]
        )
        return {
            "jsonrpc": "2.0",
            "id": payload.get("id"),
            "result": {
                "protocolVersion": protocol,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "odoo-mcp", "version": "15.0.1.0.0"},
            },
        }

    def _dispatch(self, access_key, payload):
        """Execute a supported MCP method with the permissions of the key."""
        method = payload["method"]
        if method == "initialize":
            return self._json_response(self._initialize(payload))
        if method == "ping":
            return self._json_response(
                {"jsonrpc": "2.0", "id": payload.get("id"), "result": {}}
            )
        if method == "tools/list":
            return self._json_response(access_key._tools_list(payload))
        if method == "tools/call":
            return self._json_response(access_key._tools_call(payload))
        return self._error(-32601, "Method not found", payload.get("id"))

    @http.route(
        "/mcp/<string:key>",
        type="http",
        auth="none",
        methods=["POST", "GET", "DELETE"],
        csrf=False,
        save_session=False,
    )
    def mcp_endpoint(self, key, **kwargs):
        if not request.db:
            return self._error(-32000, "Database unavailable", status=503)
        # Elevation is limited to authentication/configuration metadata. Never
        # accept identity, company or sudo context from a body or browser session.
        env = api.Environment(request.cr, SUPERUSER_ID, {})
        response = self._check_origin(env)
        if response:
            return response
        key_id = self._authenticate(env, key)
        if not key_id:
            response = self._error(-32000, "Connection failed", status=401)
            response.headers["WWW-Authenticate"] = "Bearer"
            return response
        response = self._check_transport()
        if response:
            return response
        body = request.httprequest.get_data(cache=False)
        if len(body) > MAX_REQUEST_BYTES:
            return self._error(-32600, "Request too large", status=413)
        try:
            payload = json.loads(body)
        except ValueError:
            return self._error(-32700, "Parse error", status=400)
        response = self._check_payload(payload)
        if response:
            return response
        # Notifications have no response and cannot execute tools/call.
        if "id" not in payload:
            return Response(status=202)
        return self._dispatch(self._get_access_key(env, key_id), payload)
