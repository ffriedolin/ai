# Copyright 2026 Dixmit, Franz Fiedl
# License AGPL-3.0 or later (https://www.gnu.org/licenses/agpl).

import json
import logging
from hashlib import sha256

from jsonschema import ValidationError, validate

from odoo import api, fields, models
from odoo.exceptions import AccessError, UserError
from odoo.tools import date_utils

_logger = logging.getLogger(__name__)


class McpServerKey(models.Model):
    _name = "mcp.server.key"
    _description = "Mcp Server Key"

    name = fields.Char(required=True)
    server_id = fields.Many2one("mcp.server", required=True, ondelete="cascade")
    hashed_key = fields.Char(copy=False, groups="base.group_system")
    state = fields.Selection(
        [("active", "Active"), ("expired", "Expired")], default="active", required=True
    )
    user_id = fields.Many2one(
        "res.users",
        default=lambda self: self.env.user,
        required=True,
        domain=[("active", "=", True), ("share", "=", False)],
    )
    expiration_date = fields.Datetime()
    expired_on = fields.Datetime(readonly=True)

    _sql_constraints = [
        ("key_uniq", "unique(hashed_key)", "The key must be unique"),
    ]

    def expire_key(self):
        self.filtered(lambda key: key.state == "active").write(
            {"state": "expired", "expired_on": fields.Datetime.now()}
        )

    @api.model
    def _hash_key(self, key):
        return sha256(key.encode()).hexdigest()

    @api.model
    def _get_mcp_server_by_key(self, key, security_key):
        # Do not cache bearer tokens or their authentication result: changes to
        # users, servers, keys and expiration must take effect on every worker.
        access_key = self.sudo().search(
            [
                ("server_id.key", "=", key),
                ("server_id.active", "=", True),
                ("hashed_key", "=", self._hash_key(security_key)),
                ("state", "=", "active"),
                ("user_id.active", "=", True),
                ("user_id.share", "=", False),
                "|",
                ("expiration_date", "=", False),
                ("expiration_date", ">", fields.Datetime.now()),
            ],
            limit=1,
        )
        return (
            (access_key.id, access_key.expiration_date)
            if access_key
            else (False, False)
        )

    def _available_tools(self):
        self.ensure_one()
        # Key/server configuration is administrator-only. Tools run as the
        # configured user, without carrying sudo from the authentication lookup.
        return self.sudo().server_id.tool_ids.with_env(self.env).sudo(False)

    def _tools_list(self, payload):
        return {
            "jsonrpc": "2.0",
            "id": payload.get("id"),
            "result": {
                "tools": [
                    tool._get_tool_definition() for tool in self._available_tools()
                ]
            },
        }

    def _tools_call(self, payload):
        self.ensure_one()
        params = payload.get("params", {})
        tool_name = params.get("name")
        args = params.get("arguments", {})
        request_id = payload.get("id")
        if not isinstance(tool_name, str) or not isinstance(args, dict):
            return self._rpc_error(request_id, -32602, "Invalid tool parameters")
        tool = self._available_tools().filtered(lambda t: t.name == tool_name)
        log_vals = {
            "request": json.dumps(params),
            "server_id": self.sudo().server_id.id,
            "server_key_id": self.id,
        }
        if not tool:
            self._add_log(**log_vals, error="Tool not found")
            return self._rpc_error(request_id, -32602, "Unknown tool")
        definition = tool._get_tool_definition()
        try:
            validate(args, definition["inputSchema"])
        except ValidationError:
            self._add_log(**log_vals, error="Invalid tool arguments")
            return self._rpc_error(request_id, -32602, "Invalid tool arguments")
        try:
            # Flush/clear the environment on rollback as well as rolling back
            # SQL, so a failing tool cannot leave writes in the ORM cache.
            with self.env.cr.savepoint():
                result = tool._execute_tool(**args) or {}
                validate(result, definition["outputSchema"])
                serialized = json.dumps(result, default=date_utils.json_default)
                self._add_log(**log_vals, response=serialized)
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "structuredContent": json.loads(serialized),
                    "content": [{"type": "text", "text": serialized}],
                    "isError": False,
                },
            }
        except (AccessError, UserError, ValueError):
            message = "Tool execution denied or invalid input"
        except Exception:
            _logger.exception("MCP tool %s failed", tool_name)
            message = "Tool execution failed"
        self._add_log(**log_vals, error=message)
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {"content": [{"type": "text", "text": message}], "isError": True},
        }

    def _rpc_error(self, request_id, code, message):
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }

    def _add_log(self, **log_vals):
        return self.env["mcp.server.log"].sudo().create(log_vals)
