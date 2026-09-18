# Copyright 2026 Franz Fiedl
# License AGPL-3.0 or later (https://www.gnu.org/licenses/agpl).

import re

from odoo import http

_get_request = http.Root.get_request


def _get_mcp_request(self, httprequest):
    # Odoo 15 selects JsonRequest by Content-Type before matching a route.
    # MCP needs the unwrapped JSON-RPC body and HTTP status codes instead.
    # Limit the adapter to our endpoint; Odoo JSON routes and MuK /mcp keep
    # their original request handling.
    if re.fullmatch(r"/mcp/[^/]+", httprequest.path):
        return http.HttpRequest(httprequest)
    return _get_request(self, httprequest)


http.Root.get_request = _get_mcp_request
