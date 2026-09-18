# Copyright 2026 Franz Fiedl
# License AGPL-3.0 or later (https://www.gnu.org/licenses/agpl).

from odoo import _, models
from odoo.exceptions import AccessError

from ..tools import aitool

MODEL_SCHEMA = {"type": "string", "minLength": 1}
FIELDS_SCHEMA = {
    "type": "array",
    "items": {"type": "string", "minLength": 1},
    "minItems": 1,
    "maxItems": 50,
    "uniqueItems": True,
}


class AiToolRead(models.Model):
    _inherit = "ai.tool"

    def _ai_read_model(self, model):
        if "ai_mcp_allowed_models" in self.env.context:
            if model not in self.env.context["ai_mcp_allowed_models"]:
                raise AccessError(_("Model is not allowed on this MCP server"))
        if model not in self.env or self.env[model]._transient:
            raise ValueError(_("Unknown or transient model"))
        target = self.env[model].sudo(False)
        target.check_access_rights("read")
        return target

    def _ai_read_fields(self, target, fields):
        if not isinstance(fields, list) or not 1 <= len(fields) <= 50:
            raise ValueError(_("Provide between 1 and 50 field names"))
        available = target.fields_get(fields)
        if any(
            name not in available or available[name]["type"] == "binary"
            for name in fields
        ):
            raise AccessError(_("Unknown, restricted or binary field"))
        return fields

    @aitool(
        input_schema={
            "model": MODEL_SCHEMA,
            "domain": {"type": "array", "maxItems": 100},
            "fields": FIELDS_SCHEMA,
            "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            "offset": {"type": "integer", "minimum": 0},
            "order": {"type": "string"},
        },
        required_inputs=["model", "fields"],
        output_schema={"records": {"type": "array", "items": {"type": "object"}}},
    )
    def _ai_search_records(
        self, model, fields, domain=None, limit=20, offset=0, order=None
    ):
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 100
        ):
            raise ValueError(_("Limit must be between 1 and 100"))
        if not isinstance(offset, int) or offset < 0:
            raise ValueError(_("Offset must be nonnegative"))
        if domain is not None and (not isinstance(domain, list) or len(domain) > 100):
            raise ValueError(_("Domain must be a bounded list"))
        target = self._ai_read_model(model)
        fields = self._ai_read_fields(target, fields)
        return {
            "records": target.search_read(
                domain or [], fields=fields, limit=limit, offset=offset, order=order
            )
        }

    @aitool(
        input_schema={
            "model": MODEL_SCHEMA,
            "ids": {
                "type": "array",
                "items": {"type": "integer", "minimum": 1},
                "minItems": 1,
                "maxItems": 100,
                "uniqueItems": True,
            },
            "fields": FIELDS_SCHEMA,
        },
        required_inputs=["model", "ids", "fields"],
        output_schema={"records": {"type": "array", "items": {"type": "object"}}},
    )
    def _ai_read_records(self, model, ids, fields):
        if (
            not isinstance(ids, list)
            or not 1 <= len(ids) <= 100
            or any(
                isinstance(value, bool) or not isinstance(value, int) or value <= 0
                for value in ids
            )
        ):
            raise ValueError(_("Provide between 1 and 100 positive record IDs"))
        target = self._ai_read_model(model)
        fields = self._ai_read_fields(target, fields)
        return {"records": target.browse(ids).exists().read(fields)}

    @aitool(
        input_schema={"model": MODEL_SCHEMA, "fields": FIELDS_SCHEMA},
        required_inputs=["model", "fields"],
        output_schema={"fields": {"type": "object"}},
    )
    def _ai_get_fields(self, model, fields):
        target = self._ai_read_model(model)
        fields = self._ai_read_fields(target, fields)
        return {
            "fields": target.fields_get(
                fields,
                attributes=["string", "type", "required", "relation", "selection"],
            )
        }
