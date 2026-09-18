# Copyright 2026 Franz Fiedl
# License AGPL-3.0 or later (https://www.gnu.org/licenses/agpl).

import json
from unittest.mock import patch

from odoo.exceptions import ValidationError
from odoo.tests.common import HttpCase, new_test_user
from odoo.tools import mute_logger


class TestMcpSecurity(HttpCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.user = new_test_user(
            cls.env, login="mcp_security_user", groups="base.group_user"
        )
        cls.tools = cls.env.ref("ai_tool.current_date")
        for name in ("search_records", "read_records", "get_fields"):
            cls.tools |= cls.env.ref("ai_tool." + name)
        cls.server = cls.env["mcp.server"].create(
            {
                "name": "Security test",
                "tool_ids": [(6, 0, cls.tools.ids)],
                "allowed_model_ids": [(4, cls.env["ir.model"]._get_id("res.partner"))],
            }
        )
        # The wizard delegates to mcp.server.key, so the server has to be
        # passed as a default in order to reach the delegated record too.
        wizard = (
            cls.env["mcp.server.key.add"]
            .with_context(default_server_id=cls.server.id)
            .create({"name": "Security key", "user_id": cls.user.id})
        )
        wizard.generate_key()
        cls.token = wizard.key
        cls.access_key = wizard.key_id
        cls.partner = cls.env["res.partner"].create({"name": "MCP visible partner"})

    def _post(self, method="ping", params=None, headers=None, body=None):
        request_headers = {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + self.token,
            "Accept": "application/json, text/event-stream",
        }
        request_headers.update(headers or {})
        if body is None:
            body = json.dumps(
                {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
            )
        return self.url_open(
            "/mcp/" + self.server.key, data=body, headers=request_headers
        )

    def _call(self, name, arguments):
        response = self._post("tools/call", {"name": name, "arguments": arguments})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def _assert_rejected(self):
        response = self._post()
        self.assertEqual(response.status_code, 401, response.text)
        self.assertEqual(response.headers["WWW-Authenticate"], "Bearer")

    def test_revocation_after_successful_authentication(self):
        self.assertEqual(self._post().status_code, 200)
        self.access_key.expire_key()
        self._assert_rejected()

    def test_key_deletion_after_successful_authentication(self):
        self.assertEqual(self._post().status_code, 200)
        self.access_key.unlink()
        self._assert_rejected()

    def test_key_rotation_after_successful_authentication(self):
        self.assertEqual(self._post().status_code, 200)
        self.access_key.hashed_key = self.access_key._hash_key("new-security-token")
        self._assert_rejected()
        self.token = "new-security-token"
        self.assertEqual(self._post().status_code, 200)

    def test_server_archive_after_successful_authentication(self):
        self.assertEqual(self._post().status_code, 200)
        self.server.active = False
        self._assert_rejected()

    def test_disabled_user_after_successful_authentication(self):
        self.assertEqual(self._post().status_code, 200)
        self.user.active = False
        self._assert_rejected()

    def test_portal_user_cannot_authenticate(self):
        self.user.groups_id = [(6, 0, [self.env.ref("base.group_portal").id])]
        self._assert_rejected()

    def test_unknown_token_can_be_created_after_failed_authentication(self):
        self.token = "new-client-token"
        self._assert_rejected()
        self.access_key.hashed_key = self.access_key._hash_key(self.token)
        self.assertEqual(self._post().status_code, 200)

    def test_malformed_json_and_payloads(self):
        for body, code in (
            ("{", -32700),
            ("null", -32600),
            ("[]", -32600),
            ('{"jsonrpc":"2.0","id":true,"method":"ping"}', -32600),
            ('{"jsonrpc":"1.0","id":1,"method":"ping"}', -32600),
            ('{"jsonrpc":"2.0","id":1,"method":[]}', -32600),
            ('{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}', -32602),
        ):
            with self.subTest(body=body):
                response = self._post(body=body)
                self.assertEqual(response.status_code, 400, response.text)
                self.assertEqual(response.json()["error"]["code"], code)

    def test_request_size_limit(self):
        self.assertEqual(self._post(body=" " * (1024 * 1024 + 1)).status_code, 413)

    def test_wrong_content_type(self):
        self.assertEqual(
            self._post(headers={"Content-Type": "text/plain"}).status_code, 415
        )

    def test_lowercase_bearer(self):
        self.assertEqual(
            self._post(headers={"Authorization": "bearer " + self.token}).status_code,
            200,
        )

    def test_notifications_have_empty_accepted_response(self):
        for method in (
            "notifications/initialized",
            "notifications/cancelled",
            "tools/call",
        ):
            response = self._post(body=json.dumps({"jsonrpc": "2.0", "method": method}))
            self.assertEqual(response.status_code, 202)
            self.assertFalse(response.content)
        self.assertFalse(
            self.env["mcp.server.log"].search([("server_id", "=", self.server.id)])
        )

    def test_no_sse_stream(self):
        response = self.url_open(
            "/mcp/" + self.server.key, headers={"Authorization": "Bearer " + self.token}
        )
        self.assertEqual(response.status_code, 405)

    def test_protocol_negotiation(self):
        for requested, expected in (
            ("2025-03-26", "2025-03-26"),
            ("2025-06-18", "2025-06-18"),
            ("2025-11-25", "2025-11-25"),
            ("unknown", "2025-11-25"),
        ):
            result = self._post("initialize", {"protocolVersion": requested}).json()[
                "result"
            ]
            self.assertEqual(result["protocolVersion"], expected)
            self.assertFalse(result["capabilities"]["tools"]["listChanged"])
        self.assertEqual(
            self._post(headers={"MCP-Protocol-Version": "unknown"}).status_code, 400
        )

    def test_origin_allowlist(self):
        config = self.env["ir.config_parameter"]
        config.set_param("web.base.url", "https://trusted.example")
        config.set_param("ai_oca_mcp.allowed_origins", "https://client.example")
        for origin in ("https://trusted.example", "https://client.example"):
            self.assertEqual(self._post(headers={"Origin": origin}).status_code, 200)
        response = self._post(
            headers={"Origin": "https://attacker.example", "Host": "attacker.example"}
        )
        self.assertEqual(response.status_code, 403)

    def test_search_records(self):
        result = self._call(
            "search_records",
            {
                "model": "res.partner",
                "fields": ["name"],
                "domain": [["id", "=", self.partner.id]],
            },
        )["result"]
        self.assertFalse(result["isError"])
        self.assertEqual(
            result["structuredContent"]["records"],
            [{"id": self.partner.id, "name": self.partner.name}],
        )

    def test_read_records_and_fields(self):
        result = self._call(
            "read_records",
            {"model": "res.partner", "ids": [self.partner.id], "fields": ["name"]},
        )["result"]
        self.assertFalse(result["isError"])
        self.assertEqual(
            result["structuredContent"]["records"][0]["name"], self.partner.name
        )
        result = self._call("get_fields", {"model": "res.partner", "fields": ["name"]})[
            "result"
        ]
        self.assertEqual(result["structuredContent"]["fields"]["name"]["type"], "char")

    def test_schema_rejects_unknown_and_unbounded_arguments(self):
        for args in (
            {"model": "res.partner", "fields": ["name"], "limit": 0},
            {"model": "res.partner", "fields": ["name"], "limit": 101},
            {"model": "res.partner", "fields": ["name"], "limit": True},
            {"model": "res.partner", "fields": ["name"], "sudo": True},
            {"model": "res.partner", "fields": []},
        ):
            self.assertEqual(
                self._call("search_records", args)["error"]["code"], -32602
            )
        for args in ([], {"name": []}, {"name": "get_date", "arguments": []}):
            if isinstance(args, list):
                response = self._post(
                    body='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}'
                )
                self.assertEqual(response.status_code, 400)
            else:
                self.assertEqual(
                    self._post("tools/call", args).json()["error"]["code"], -32602
                )

    def test_model_allowlist(self):
        result = self._call(
            "search_records", {"model": "res.users", "fields": ["login"]}
        )["result"]
        self.assertTrue(result["isError"])
        self.server.allowed_model_ids = [(5, 0, 0)]
        self.assertTrue(
            self._call("search_records", {"model": "res.partner", "fields": ["name"]})[
                "result"
            ]["isError"]
        )

    @mute_logger("odoo.addons.base.models.ir_model")
    def test_model_access_rights(self):
        self.server.allowed_model_ids = [
            (4, self.env["ir.model"]._get_id("ir.config_parameter"))
        ]
        result = self._call(
            "search_records",
            {"model": "ir.config_parameter", "fields": ["key", "value"]},
        )["result"]
        self.assertTrue(result["isError"])
        self.assertNotIn("structuredContent", result)

    @mute_logger("odoo.addons.base.models.ir_rule")
    def test_record_rules_apply_to_search_and_read(self):
        self.env["ir.rule"].create(
            {
                "name": "MCP deny partner",
                "model_id": self.env["ir.model"]._get_id("res.partner"),
                "domain_force": "[('id', '!=', %d)]" % self.partner.id,
            }
        )
        result = self._call(
            "search_records",
            {
                "model": "res.partner",
                "fields": ["name"],
                "domain": [["id", "=", self.partner.id]],
            },
        )["result"]
        self.assertEqual(result["structuredContent"]["records"], [])
        result = self._call(
            "read_records",
            {"model": "res.partner", "fields": ["name"], "ids": [self.partner.id]},
        )["result"]
        self.assertTrue(result["isError"])

    def test_binary_fields_are_blocked(self):
        self.assertTrue(
            self._call(
                "read_records",
                {
                    "model": "res.partner",
                    "fields": ["image_1920"],
                    "ids": [self.partner.id],
                },
            )["result"]["isError"]
        )

    @mute_logger("odoo.addons.ai_oca_mcp.models.mcp_server_key")
    def test_failed_tool_rolls_back_writes_without_exposing_exception(self):
        original = type(self.env["ai.tool"])._ai_get_date

        def fail(tool):
            tool.env["res.partner"].browse(self.partner.id).write(
                {"name": "Must roll back"}
            )
            raise RuntimeError("private exception detail")

        fail._ai_tool = original._ai_tool
        with patch.object(type(self.env["ai.tool"]), "_ai_get_date", fail):
            result = self._call("get_date", {})["result"]
        self.assertTrue(result["isError"])
        self.assertNotIn("private exception detail", json.dumps(result))
        self.partner.invalidate_cache()
        self.assertEqual(self.partner.name, "MCP visible partner")
        self.assertTrue(
            self.env["mcp.server.log"].search(
                [("server_id", "=", self.server.id), ("error", "!=", False)]
            )
        )

    def test_server_rejects_non_generic_tools(self):
        with self.assertRaises(ValidationError), self.env.cr.savepoint():
            self.server.tool_ids = [(4, self.env.ref("ai_tool.post_message").id)]

    def test_server_rejects_duplicate_tool_names(self):
        duplicate = self.env.ref("ai_tool.current_date").copy()
        with self.assertRaises(ValidationError), self.env.cr.savepoint():
            self.server.tool_ids = [(4, duplicate.id)]

    def test_odoo_json_routes_keep_json_request_dispatch(self):
        response = self.url_open(
            "/web/session/get_session_info",
            data=json.dumps(
                {"jsonrpc": "2.0", "id": 77, "method": "call", "params": {}}
            ),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["id"], 77)
