# Copyright 2026 Dixmit
# License AGPL-3.0 or later (https://www.gnu.org/licenses/agpl).

from odoo import api, models, tools


class IrUiMenu(models.Model):
    _inherit = "ir.ui.menu"

    @api.model
    def _visible_menu_ids(self, debug=False):
        if self.env.context.get("ai_call"):
            return self._ai_visible_menu_ids(debug)
        return super()._visible_menu_ids(debug)

    @api.model
    @tools.ormcache("frozenset(self.env.user._get_group_ids())", "debug")
    def _ai_visible_menu_ids(self, debug=False):
        """``_visible_menu_ids()`` for the groups of an AI call. The cache of the
        original uses all groups of the user as its key, so it is left out."""
        return super()._visible_menu_ids.__cache__.method(self, debug)
