# onec-stand-mcp

Zero-Docker MCP server for safe queries and BSL snippets on a dev/test 1C infobase via `stand-exec.cfe` (`rollback=true` by default).

## Environment

- `ONEC_STAND_URL` (required, e.g. `http://localhost:8200/dev_app`)
- `ONEC_STAND_ROLE` (required: `dev` or `test`; `prod` is strictly rejected)
- `ONEC_STAND_USER`, `ONEC_STAND_PASSWORD` (optional Basic Auth)
- `ONEC_STAND_ALLOW_WRITE` (`false` by default; required `true` for `rollback=false` or `stand_publish_odata`)
- `ONEC_STAND_TIMEOUT` (default `120` seconds)
