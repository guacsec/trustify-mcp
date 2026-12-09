# Trustify MCP Server

An [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) server for interacting with a [Trustify](https://github.com/trustification/trustify) instance. Built with the [official MCP Rust SDK](https://github.com/modelcontextprotocol/rust-sdk), it supports Stdio, SSE, and Streamable HTTP transports.

## Available Tools

| Tool | Description |
|---|---|
| `trustify_info` | Get version and capability information from a Trustify instance |
| `trustify_sboms_list` | Search and list SBOMs ingested into Trustify |
| `trustify_sbom_details` | Get the details of a specific SBOM by its URI |
| `trustify_sbom_list_packages` | List packages contained in a specific SBOM |
| `trustify_sbom_list_advisories` | List all advisories with vulnerabilities related to a specific SBOM |
| `trustify_purl_vulnerabilities` | Get vulnerabilities affecting a specific package by its PURL |
| `trustify_vulnerabilities_list` | Search vulnerabilities by severity, publication date, and sort order |
| `trustify_vulnerabilities_for_multiple_purls` | Get vulnerabilities affecting multiple packages in a single request |
| `trustify_vulnerability_details` | Get detailed information about a specific vulnerability by CVE ID |
| `trustify_advisories_list` | Search advisories by severity, publication date, and sort order |
| `trustify_advisory_details` | Get the details of a specific advisory by its URI |
| `url_encode` | URL-encode a string (useful for encoding PURLs before passing them to other tools) |

## Example Prompts

### Exploring your Trustify instance

- "What version of Trustify is running and what formats does it support?"
- "List the 10 most recently ingested SBOMs"
- "Show me the details of the SBOM with URI `urn:uuid:...`"

### Investigating vulnerabilities

- "What are the latest critical vulnerabilities published in the last 30 days?"
- "Tell me about CVE-2024-3094 — what advisories mention it and what packages are affected?"
- "Are there any known vulnerabilities affecting `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`?"

### Analyzing supply chain risk

- "What packages are in the SBOM `urn:uuid:...` and which of them have known vulnerabilities?"
- "Check these packages for vulnerabilities: `pkg:maven/org.jenkins-ci.main/jenkins-core@2.145`, `pkg:pypi/tensorflow-gpu@2.6.5`"
- "List all advisories with high or critical severity and show which of my SBOMs are affected"

### Composing multi-step queries

- "Find all SBOMs that contain log4j, then check each one for related advisories"
- "Search for critical vulnerabilities from the last week, then for each one find which of my SBOMs are affected"

## Setup

### Environment Variables

To run the MCP server, both stdio and SSE, some env variables must be provided in order to interact with a Trustify instance:

| Variable | Required | Description |
|---|---|---|
| `API_URL` | Yes | Base URL of the Trustify instance |
| `OPENID_ISSUER_URL` | Yes | OpenID Connect issuer URL |
| `OPENID_CLIENT_ID` | Yes | OIDC client ID |
| `OPENID_CLIENT_SECRET` | Yes | OIDC client secret |
| `AUTH_DISABLED` | No | Set to `true` to disable authentication on the MCP server's HTTP/SSE endpoints (does not affect outbound API authentication) |

For development purposes, the authentication to the MCP server (not to the remote Trustify APIs) can be disabled running the MCP server with the environment variable `AUTH_DISABLED=true`.

### Stdio

The MCP Clients, e.g. [MCP Inspector](https://github.com/modelcontextprotocol/inspector) and Claude Desktop, usually requires the path to the binary of the MCP Server so it's a matter of building the Trustify MCP Server with the stdio transportation in order to consume it from MCP Clients.  
To build it, run the command:

```shell
cargo build --release --bin stdio
```

and the built binary for the Trustify MCP Server will be available at the path `target/release/stdio`.

### Claude Code

Add to your project's `.mcp.json`:

```json
{
  "mcpServers": {
    "trustify": {
      "type": "stdio",
      "command": "/path/to/trustify-mcp/target/release/stdio",
      "env": {
        "API_URL": "http://localhost:8080",
        "OPENID_ISSUER_URL": "http://localhost:8090/realms/trustify",
        "OPENID_CLIENT_ID": "your-client-id",
        "OPENID_CLIENT_SECRET": "your-client-secret"
      }
    }
  }
}
```

### Claude Desktop

Add to your Claude Desktop configuration (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "trustify": {
      "command": "/path/to/trustify-mcp/target/release/stdio",
      "env": {
        "API_URL": "http://localhost:8080",
        "OPENID_ISSUER_URL": "http://localhost:8090/realms/trustify",
        "OPENID_CLIENT_ID": "your-client-id",
        "OPENID_CLIENT_SECRET": "your-client-secret"
      }
    }
  }
}
```

### SSE

To run the MCP Server with the SSE transportation using `cargo run`, execute

```shell
API_URL=<API URL> OPENID_ISSUER_URL=<OpenID Issuer URL> OPENID_CLIENT_ID=<OpenID Client ID> OPENID_CLIENT_SECRET=<OpenID Client secret> cargo run --release --bin sse
```
and it will be available at the URL http://localhost:8081/sse

### Streamable HTTP

To run the MCP Server with the Streamable HTTP transportation using `cargo run`, execute

```shell
API_URL=<API URL> OPENID_ISSUER_URL=<OpenID Issuer URL> OPENID_CLIENT_ID=<OpenID Client ID> OPENID_CLIENT_SECRET=<OpenID Client secret> cargo run --release --bin streamable
```
and it will be available at the URL http://localhost:8082/mcp
