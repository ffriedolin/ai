# Copyright 2026 Dixmit
# License AGPL-3.0 or later (https://www.gnu.org/licenses/agpl).

import json
import re

from odoo import fields, http
from odoo.http import Response, request


class McpController(http.Controller):
    def _json_response(self, data, status=200):
        # Odoo 15 has no request.make_json_response().
        return Response(
            json.dumps(data), status=status, content_type="application/json"
        )

    @http.route(
        "/mcp/<string:key>", type="http", auth="none", methods=["POST"], csrf=False
    )
    def mcp_endpoint(self, key, **kwargs):
        match = re.match(
            r"Bearer (.+)", request.httprequest.headers.get("Authorization", "")
        )
        payload = json.loads(request.httprequest.data.decode("utf-8"))
        if not match:
            return self._json_response(
                {
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "error": {"code": -32000, "message": "Connection failed"},
                },
                status=401,
            )
        security_key = match.group(1).strip()
        server_id, expiration_date = (
            request.env["mcp.server.key"]
            .sudo()
            ._get_mcp_server_by_key(key, security_key)
        )
        if expiration_date and expiration_date < fields.Datetime.now():
            request.env["mcp.server.key"].sudo().browse(server_id).expire_key()
            server_id = False
        if not server_id:
            return self._json_response(
                {
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "error": {"code": -32000, "message": "Connection failed"},
                }
            )
        server = request.env["mcp.server.key"].sudo().browse(server_id)
        server = server.with_user(server.user_id.id)
        method = payload.get("method")
        if method == "initialize":
            return self._json_response(
                {
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {"listChanged": True}},
                        "serverInfo": {"name": "odoo-mcp", "version": "0.1.0"},
                    },
                }
            )

        if method == "tools/list":
            return self._json_response(server._tools_list(payload))

        if method == "tools/call":
            return self._json_response(server._tools_call(payload))

        return self._json_response(
            {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "error": {"code": -32601, "message": "Method not found"},
            }
        )
