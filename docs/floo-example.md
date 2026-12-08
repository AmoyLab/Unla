# Example: Proxy the Floo MCP Server

[Floo](https://getfloo.com) is a platform that runs agents' web apps in
production: hosting, Postgres, sign-in for people and agents, scheduled jobs,
file storage, secrets, and logs. Its MCP server is remote and live at
`https://api.getfloo.com/mcp` (Streamable HTTP transport, 40 tools including
`list_orgs`, `list_apps`, `create_app`, `plan_deploy`, `list_deploys`,
`get_logs`, and `set_env_var`). Floo docs:
https://getfloo.com/docs/guides/mcp

The example config [`configs/floo.yaml`](../configs/floo.yaml) proxies that
remote server through Unla, following the `streamable-http` entry in
[`configs/proxy-mcp-exp.yaml`](../configs/proxy-mcp-exp.yaml).

## Setup

1. Set your Floo API key in the gateway environment (Floo also supports
   OAuth; the config uses the Bearer key):

   ```bash
   export FLOO_KEY="your-floo-api-key"
   ```

2. Add an MCP Server in the Unla web interface and paste the contents of
   `configs/floo.yaml`, then save. The config forwards the key as an
   `Authorization: Bearer` header rendered from the `FLOO_KEY` environment
   variable, so no secret is stored in the YAML file.

3. Connect your MCP client to the gateway endpoint:

   - MCP Streamable HTTP: `http://localhost:5235/mcp/floo/mcp`
   - MCP SSE: `http://localhost:5235/mcp/floo/sse`

Your agent can then call Floo's tools through Unla, for example to list its
apps, create and deploy a new app, read deploy logs, or set environment
variables.
