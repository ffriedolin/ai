Every access key acts with the permissions of the Odoo user it is linked
to. Create a dedicated user for each client and give it exactly the
access rights the client needs; the module never grants more than that
user already has.

The tools that search and read arbitrary records only reach the models
listed in **Allowed Models** on the MCP server. The list is empty by
default, which disables those tools.

A browser client sends an `Origin` header. Such requests are only
accepted for the web base URL of the database and for the origins listed
in the system parameter `ai_oca_mcp.allowed_origins`, as a comma
separated list. Clients that are not browsers, such as n8n, are not
affected.
