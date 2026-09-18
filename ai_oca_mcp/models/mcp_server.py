# Copyright 2026 Dixmit
# License AGPL-3.0 or later (https://www.gnu.org/licenses/agpl).

from uuid import uuid4

from odoo import _, api, fields, models
from odoo.exceptions import ValidationError


class McpServer(models.Model):

    _name = "mcp.server"
    _description = "Mcp Server"

    name = fields.Char()
    description = fields.Text()
    active = fields.Boolean(default=True)
    key = fields.Char(
        required=True,
        copy=False,
        default=lambda self: uuid4(),
        groups="base.group_system",
    )
    tool_ids = fields.Many2many(
        "ai.tool", string="Tools", domain=[("kind", "=", "generic")]
    )
    allowed_model_ids = fields.Many2many(
        "ir.model",
        string="Allowed Models",
        domain=[("transient", "=", False)],
        help="Models exposed by the record search, read and field inspection tools. "
        "An empty list disables these tools. Odoo access rights still apply.",
    )
    url = fields.Char(
        compute="_compute_url",
        groups="base.group_system",
    )
    key_ids = fields.One2many("mcp.server.key", "server_id", string="Access Keys")

    _sql_constraints = [
        ("key_uniq", "unique(key)", "The key must be unique"),
    ]

    @api.constrains("tool_ids")
    def _check_tools(self):
        for server in self:
            if any(tool.kind != "generic" for tool in server.tool_ids):
                raise ValidationError(_("MCP servers only support generic tools."))
            names = server.tool_ids.mapped("name")
            if len(names) != len(set(names)):
                raise ValidationError(_("MCP tool names must be unique per server."))

    @api.depends("key")
    def _compute_url(self):
        base_url = self.env["ir.config_parameter"].sudo().get_param("web.base.url")
        for record in self:
            record.url = f"{base_url}/mcp/{record.key}"
