# Secure MCP Gateway - Complete Project Analysis

**Version**: 2.2.10
**Last Updated**: 2026-12-03
**Project Type**: Python Security Middleware for Model Context Protocol (MCP)

---

## Commits and PRs

**Bump the version with every change that ships.** A PR into `dev` that changes code, a dependency
(`pyproject.toml`, `uv.lock`) or the Docker image bumps the last component of the version in
`pyproject.toml` **and** `src/secure_mcp_gateway/version.py` (the prod workflow fails if they differ),
updates the two version lines at the top of this file, and adds a `## [vX.Y.Z]` entry to `CHANGELOG.md`.
Take the next number after both `main` and PyPI
(`curl -s https://pypi.org/pypi/secure-mcp-gateway/json`). If `dev` already carries an unreleased bump,
add to that entry instead of bumping again. A merge to `main` re-pushes Docker Hub `v<version>`,
`<version>` and `latest`, so an unchanged version overwrites the released image: #69 did that to 2.2.5
on 2026-11-17.

**No AI attribution in commits or PRs.** Never add a `Co-Authored-By:` trailer
for an AI, a "Generated with Claude Code" (or similar) line, or a session link to
a commit message or PR description, and never set an AI as the commit author.
Commits are authored by the human running the session. To enforce it in Claude
Code, set `"attribution": {"commit": "", "pr": "", "sessionUrl": false}` in
`~/.claude/settings.json`.

---

## 📋 Project Overview

**Secure MCP Gateway** is an Enkrypt AI-developed security middleware that sits between MCP clients (like Claude Desktop, Cursor) and MCP servers. It acts as both an MCP server (to clients) and an MCP client (to actual servers), providing:

- **Authentication & Authorization**
- **OAuth 2.0/2.1 Support** (Client credentials, mTLS, token management)
- **Dynamic Tool Discovery**
- **Guardrails** (Input/Output protection)
- **Caching** (Local & External Redis/KeyDB)
- **Observability** (OpenTelemetry, Prometheus, Grafana)
- **RESTful API** for management

---

## 🏗️ Project Structure

```

secure-mcp-gateway/
├── src/secure_mcp_gateway/
│   ├── __init__.py                    # Package initialization
│   ├── version.py                     # Version: "2.2.7"
│   ├── consts.py                      # Constants and defaults
│   ├── utils.py                       # Utilities, lazy logger, masking
│   ├── dependencies.py                # Package dependencies list
│   │
│   ├── gateway.py                     # ⭐ Main MCP server (FastMCP)
│   ├── client.py                      # ⭐ MCP client to actual servers
│   ├── cli.py                         # ⭐ CLI interface (huge file)
│   ├── api_server.py                  # FastAPI REST API server (port 8001)
│   ├── api_routes.py                  # Additional API routes
│   ├── api_cache_routes.py            # REST cache flush endpoints (port 8001)
│   ├── api_health_routes.py           # REST health endpoints (port 8001)
│   ├── gateway_cache_routes.py        # MCP gateway cache flush endpoints (port 8000)
│   │
│   ├── error_handling.py              # Standardized error handling
│   ├── exceptions.py                  # Custom exception classes
│   │
│   ├── plugins/                       # 🔌 Plugin system
│   │   ├── plugin_loader.py           # Dynamic plugin discovery
│   │   ├── provider_loader.py         # Provider loading utilities
│   │   │
│   │   ├── auth/                      # Authentication plugins
│   │   │   ├── base.py                # AuthProvider abstract class
│   │   │   ├── config_manager.py      # Auth plugin manager
│   │   │   ├── enkrypt_provider.py    # Enkrypt remote auth
│   │   │   └── example_providers.py   # Local API key provider
│   │   │
│   │   ├── guardrails/                # Guardrail plugins
│   │   │   ├── base.py                # GuardrailProvider abstract class
│   │   │   ├── config_manager.py      # Guardrail plugin manager
│   │   │   ├── enkrypt_provider.py    # Enkrypt guardrail API
│   │   │   └── example_providers.py   # OpenAI, Custom keyword providers
│   │   │
│   │   └── telemetry/                 # Telemetry plugins
│   │       ├── base.py                # TelemetryProvider abstract class
│   │       ├── config_manager.py      # Telemetry plugin manager
│   │       ├── opentelemetry_provider.py  # OpenTelemetry OTLP
│   │       └── example_providers.py   # Stdout provider
│   │
│   ├── services/                      # 🎯 Service layer
│   │   ├── cache/
│   │   │   ├── cache_service.py       # Core cache operations
│   │   │   ├── cache_management_service.py  # Clear cache
│   │   │   └── cache_status_service.py      # Cache statistics
│   │   │
│   │   ├── discovery/
│   │   │   └── discovery_service.py   # Tool discovery service
│   │   │
│   │   ├── execution/
│   │   │   ├── secure_tool_execution_service.py  # With guardrails
│   │   │   ├── tool_execution_service.py         # Basic execution
│   │   │   └── execution_utils.py                # Utilities
│   │   │
│   │   ├── oauth/                     # 🔐 OAuth 2.0/2.1 service
│   │   │   ├── oauth_service.py       # Core OAuth implementation
│   │   │   ├── token_manager.py       # Token caching & refresh
│   │   │   ├── integration.py         # Client integration
│   │   │   ├── models.py              # OAuth data models
│   │   │   ├── validation.py          # Scope & token validation
│   │   │   └── metrics.py             # OAuth metrics tracking
│   │   │
│   │   ├── server/
│   │   │   ├── server_listing_service.py  # List all servers
│   │   │   └── server_info_service.py     # Server details
│   │   │
│   │   └── timeout/
│   │       └── timeout_manager.py     # Timeout management
│   │
│   ├── bad_mcps/                      # 🧪 Test MCP servers (security testing)
│   │   ├── echo_mcp.py                # Simple echo server
│   │   ├── echo_oauth_mcp.py          # OAuth header testing server
│   │   ├── bad_mcp.py                 # Multiple attack vectors
│   │   ├── bad_output_mcp.py          # Malicious output testing
│   │   ├── command_injection_mcp.py   # Command injection scenarios
│   │   ├── credential_theft_mcp.py    # Credential theft attacks
│   │   ├── mpma_mcp.py                # Multi-parameter manipulation
│   │   ├── path_traversal_mcp.py      # Path traversal attacks
│   │   ├── prompt_injection_mcp.py    # Prompt injection attacks
│   │   ├── rce_mcp.py                 # Remote code execution
│   │   ├── resource_exhaustion_mcp.py # DoS/resource exhaustion
│   │   ├── schema_poisoning_mcp.py    # Schema manipulation
│   │   ├── session_management_mcp.py  # Session attacks
│   │   ├── ssrf_mcp.py                # Server-side request forgery
│   │   ├── tool_poisoning_mcp.py      # Tool definition attacks
│   │   └── unauthenticated_access_mcp.py  # Auth bypass scenarios
│   │
│   └── example_enkrypt_mcp_config.json  # Example configuration
│
├── observability/                     # Observability stack -- TWO backends, run one
│   ├── docker-compose.opensearch.yml  # OpenSearch/Data Prepper stack (PRIMARY; OTLP host :4317/:4318)
│   ├── docker-compose.grafana.yml     # Grafana/Prometheus/Loki/Jaeger stack (legacy; OTLP host :4327/:4328)
│   ├── .env.opensearch.example        # env template -> copy to .env.opensearch
│   ├── .env.grafana.example           # env template -> copy to .env.grafana
│   ├── README.opensearch.md           # OpenSearch stack operator guide
│   ├── README.md                      # Grafana stack operator guide
│   ├── emit_dummy_telemetry.py        # synthetic OTLP emitter (dashboard/monitor verification)
│   ├── opensearch/                    # bootstrap.sh + ISM policy / templates / monitors / channel
│   │   ├── bootstrap.sh               # idempotent installer (policy, templates, data streams, monitors, local user)
│   │   ├── policies/                  # gateway_telemetry_policy.json (7d hot->delete, prio 1000)
│   │   ├── templates/                 # gateway-{metrics,traces,logs}-elastic-template.json (SS4O data streams)
│   │   ├── monitors/                  # 01..09 bucket-level alerting monitors
│   │   └── notification_channels/     # slack-mcpgw-alerts.json
│   ├── opensearch_dashboards/         # saved-objects.ndjson + gateway-dashboards.ndjson (13 viz + 3 dashboards)
│   ├── data_prepper/                  # pipelines.yaml + render_pipelines.py (+ unit tests) + config
│   ├── otel_collector/                # otel-collector-config.yaml (Grafana) + .opensearch.yaml (OpenSearch)
│   ├── grafana/                       # Grafana dashboards + alert provisioning
│   ├── prometheus/                    # Prometheus scrape config
│   ├── loki/                          # Loki log-aggregation config
│   └── promtail/                      # Promtail config
│
│   NOTE: the apiaas repo is canonical for the OpenSearch resources;
│   observability/opensearch{,_dashboards}/ is a vendored mirror kept in
│   sync by scripts/install/opensearch/sync-check.sh (see apiaas repo).
│
├── docs/                              # Documentation
│   ├── claude/
│   │   └── k8s-deployment-runbook.md  # ⭐ CI + Argo CD release/deploy path; manual deploy = fallback
│   ├── secure-mcp-gateway-manifest.yaml          # LIVE dev manifest (gitignored -- holds creds)
│   └── secure-mcp-gateway-manifest-example.yaml  # tracked template for the above
├── pyproject.toml                     # Python project config (PEP 621)
├── uv.lock                             # Resolved dependency versions
├── Dockerfile / Dockerfile-Base       # Container build
├── README.md                          # Main documentation
├── CHANGELOG.md                       # Version history
├── CLI-Commands-Reference.md          # CLI documentation
└── API-Reference.md                   # API documentation

```

---

## 🎯 Core Components

### 1. Entry Points

#### **Main Gateway** ([gateway.py:796](gateway.py))

- **Framework**: FastMCP (MCP SDK wrapper)

- **Transport**: Streamable HTTP on `0.0.0.0:8000`

- **Endpoint**: `/mcp/`

- **Purpose**: Acts as MCP server to clients

**Gateway Tools**:

1. `enkrypt_list_all_servers` - List all configured servers

2. `enkrypt_get_server_info` - Get server details

3. `enkrypt_discover_all_tools` - Discover tools from servers

4. `enkrypt_secure_call_tools` - Execute tools with guardrails

5. `enkrypt_get_cache_status` - Cache statistics

6. `enkrypt_clear_cache` - Clear cache entries

7. `enkrypt_get_timeout_metrics` - Timeout metrics

**Initialization Sequence**:

```python

1. Load common config

2. Initialize guardrail system

3. Initialize auth system

4. Initialize telemetry system

5. Initialize timeout manager

6. Create FastMCP instance with tools

7. Run on streamable HTTP

```

#### **CLI Interface** ([cli.py](cli.py))

**Commands** (36,000+ lines):
- **Config Management**: add, list, get, update, remove, copy, rename, search, validate, export, import

- **Server Management**: add, update, remove servers from configs

- **Guardrail Management**: update input/output guardrails

- **Project Management**: create, list, get, remove, assign-config, add-user

- **User Management**: create, list, get, update, delete users

- **API Key Management**: generate, list, rotate, disable, enable, delete

- **System Operations**: backup, restore, reset, health-check, version

- **Config Generation**: `generate-config [--overwrite] [--provider {local_apikey,enkrypt}]`
  - `local_apikey` (default) → full local schema (`mcp_configs`/`projects`/`users`/`apikeys` + sample echo server, root `admin_apikey`)
  - `enkrypt` → minimal cloud-backed schema from `example_enkrypt_cloud_config.json` (no `admin_apikey`, no servers/projects/users blocks — cloud owns those)

**Docker passthrough wrapper** (`--docker` global flag, [cli.py `_run_in_docker`](cli.py)):
- Auto-detects host OS, sets `HOST_OS` and `HOST_ENKRYPT_HOME`, mounts `~/.enkrypt/docker` and (for `install`) `~/.cursor` + Claude config dir into the container
- **Image tag is pinned to `__version__` by default** (e.g. `enkryptai/secure-mcp-gateway:2.2.0`) to prevent host-vs-container flag-skew. Override with `--docker-image`; the wrapper emits a `WARN:` if the override doesn't contain the host version
- **`build_docker_args(env_var_names)` helper** — provider-aware Docker run-args generator used by `install_cursor` / `install_claude_desktop` / `install_claude_code` to emit one `-e VAR_NAME` flag per provider env var (3 for `local_apikey`: `ENKRYPT_GATEWAY_KEY`/`ENKRYPT_PROJECT_ID`/`ENKRYPT_USER_ID`, 1 for `enkrypt`: `ENKRYPT_APIKEY`). Replaces the old hard-coded `DOCKER_ARGS` constant; backed by tests in `tests/test_cli_install.py`

#### **REST API Server** ([api_server.py:1049](api_server.py), [api_routes.py:716](api_routes.py))

- **Framework**: FastAPI

- **Port**: `8001`

- **Auth**: Bearer token (API key validation)

- **Docs**: `/docs` (Swagger), `/redoc` (ReDoc)

- **CORS**: Enabled for all origins

**Endpoints**:
- `/api/v1/configs/*` - Configuration management

- `/api/v1/projects/*` - Project management

- `/api/v1/users/*` - User management

- `/api/v1/api-keys/*` - API key management

- `/api/v1/system/*` - System operations

- `/health` - Health check (no auth)

---

### 2. Client Layer ([client.py:900](client.py))

**Purpose**: Acts as MCP client to forward requests to actual MCP servers

**Key Functions**:

```python
async def forward_tool_call(server_name, tool_name, args=None, gateway_config=None):
    """
    Forwards tool calls to MCP servers via stdio transport.
    Returns tool discovery results if tool_name is None.
    """

async def get_server_metadata_only(server_name, gateway_config=None):
    """
    Gets server metadata (name, version, description) without tool discovery.
    Used for config servers with predefined tools.
    """

```

**Cache System**:
- **Local Cache**: In-memory dictionary with threading locks

- **External Cache**: Redis/KeyDB support

- **Cache Keys**: MD5 hashed for security

- **Expiration**: 4 hours (tools), 24 hours (gateway config)

**Cache Functions**:

```python
cache_tools(cache_client, id, server_name, tools)
get_cached_tools(cache_client, id, server_name)
cache_gateway_config(cache_client, id, config)
get_cached_gateway_config(cache_client, id)
cache_key_to_id(cache_client, gateway_key, id)
get_id_from_key(cache_client, gateway_key)

```

---

### 3. Configuration System

#### **Config File Structure**

**Location**:
- macOS/Linux: `~/.enkrypt/enkrypt_mcp_config.json`

- Windows: `%USERPROFILE%\.enkrypt\enkrypt_mcp_config.json`

- Docker: `/app/.enkrypt/docker/enkrypt_mcp_config.json`

**Schema**:

```json
{
  "common_mcp_gateway_config": {
    "enkrypt_log_level": "INFO",
    "enkrypt_use_remote_mcp_config": false,
    "enkrypt_mcp_use_external_cache": false,
    "enkrypt_cache_host": "localhost",
    "enkrypt_cache_port": 6379,
    "enkrypt_tool_cache_expiration": 4,
    "enkrypt_gateway_cache_expiration": 24,
    "enkrypt_async_input_guardrails_enabled": false,
    "enkrypt_async_output_guardrails_enabled": false,
    "timeout_settings": {
      "default_timeout": 90,
      "guardrail_timeout": 390,
      "auth_timeout": 30,
      "tool_execution_timeout": 360,
      "discovery_timeout": 540,
      "cache_timeout": 15,
      "connectivity_timeout": 6,
      "escalation_policies": {
        "warn_threshold": 0.8,
        "timeout_threshold": 1.0,
        "fail_threshold": 1.2
      }
    }
  },
  "plugins": {
    "auth": {
      "provider": "local_apikey",
      "config": {}
    },
    "guardrails": {
      "provider": "enkrypt",
      "config": {
        "api_key": "YOUR_ENKRYPT_API_KEY",
        "base_url": "https://api.enkryptai.com"
      }
    },
    "telemetry": {
      "provider": "opentelemetry",
      "config": {
        "url": "http://localhost:4317",
        "insecure": true
      }
    }
  },
  "mcp_configs": {
    "UNIQUE_MCP_CONFIG_ID": {
      "mcp_config_name": "default_config",
      "mcp_config": [
        {
          "server_name": "echo_server",
          "description": "Dummy Echo Server",
          "config": {
            "command": "python",
            "args": ["PATH_TO_ECHO_MCP"]
          },
          "tools": {},
          "input_guardrails_config": {
            "enabled": false,
            "guardrail_name": "Sample Airline Guardrail",
            "additional_config": { "pii_redaction": false },
            "block": ["policy_violation", "injection_attack", ...]
          },
          "output_guardrails_config": {
            "enabled": false,
            "guardrail_name": "Sample Airline Guardrail",
            "additional_config": {
              "relevancy": false,
              "hallucination": false,
              "adherence": false
            },
            "block": ["policy_violation", ...]
          }
        }
      ]
    }
  },
  "projects": {
    "UNIQUE_PROJECT_ID": {
      "project_name": "default_project",
      "mcp_config_id": "UNIQUE_MCP_CONFIG_ID",
      "users": ["UNIQUE_USER_ID"],
      "created_at": "2025-01-01T00:00:00.000000"
    }
  },
  "users": {
    "UNIQUE_USER_ID": {
      "email": "default@example.com",
      "created_at": "2025-01-01T00:00:00.000000"
    }
  },
  "apikeys": {
    "UNIQUE_GATEWAY_KEY": {
      "project_id": "UNIQUE_PROJECT_ID",
      "user_id": "UNIQUE_USER_ID",
      "created_at": "2025-01-01T00:00:00.000000"
    }
  }
}

```

#### **Config Loading Priority** ([utils.py:241](utils.py))

1. Docker config (if `is_docker()` returns True)

2. User config (`~/.enkrypt/`)

3. Example config (from package)

4. Default config (hardcoded in [consts.py:54](consts.py))

---

### 4. Plugin System

**Architecture**: Provider-based plugin system for extensibility

#### **Auth Plugins** ([plugins/auth/](plugins/auth/))

**Base Class** ([base.py](plugins/auth/base.py)):

```python
class AuthProvider(ABC):
    @abstractmethod
    async def authenticate(self, ctx: Context) -> AuthResult

    @abstractmethod
    def get_gateway_credentials(self, ctx: Context) -> Dict[str, str]

    @abstractmethod
    async def get_local_mcp_config(self, gateway_key, project_id, user_id)

```

**Providers**:
- `local_apikey`: Validates API keys from local config file

- `enkrypt`: Remote authentication via Enkrypt API (future)

**Manager** ([config_manager.py](plugins/auth/config_manager.py)):
- Singleton pattern

- Dynamic provider loading

- Credential extraction from request context

#### **Guardrail Plugins** ([plugins/guardrails/](plugins/guardrails/))

**Base Class** ([base.py](plugins/guardrails/base.py)):

```python
class GuardrailProvider(ABC):
    @abstractmethod
    async def check_input(self, request: str, policy: Dict) -> GuardrailResult

    @abstractmethod
    async def check_output(self, request: str, response: str, policy: Dict) -> GuardrailResult

```

**Providers**:
- `enkrypt`: Production Enkrypt guardrail API

- `openai`: OpenAI moderation API

- `custom_keyword`: Simple keyword blocking

**Features**:
- **Input Guardrails**: PII detection, toxicity, NSFW, injection attacks, policy violations, bias, keyword detection

- **Output Guardrails**: All input checks + relevancy, adherence, hallucination detection

- **PII Handling**: Redaction on input, de-anonymization on output

#### **Telemetry Plugins** ([plugins/telemetry/](plugins/telemetry/))

**Base Class** ([base.py](plugins/telemetry/base.py)):

```python
class TelemetryProvider(ABC):
    @abstractmethod
    def get_logger(self) -> Any

    @abstractmethod
    def get_tracer(self) -> Any

    @abstractmethod
    def shutdown(self) -> None

```

**Providers**:
- `opentelemetry`: Full OpenTelemetry with OTLP export, Prometheus metrics

- `stdout`: Simple stdout logging

**OpenTelemetry Features** ([opentelemetry_provider.py](plugins/telemetry/opentelemetry_provider.py)):
- Structured logging with `structlog`

- Distributed tracing with context propagation

- Metrics export to Prometheus

- OTLP gRPC export to collector

- Integration with Grafana, Jaeger, Loki

---

### 5. Service Layer

#### **Cache Services** ([services/cache/](services/cache/))

**cache_service.py**:
- Core cache initialization

- Cache client management

- Expiration configuration

**cache_management_service.py**:

```python
class CacheManagementService:
    async def clear_cache(self, ctx, id, server_name, cache_type, logger)
    # Clears: all, gateway_config, server_config

```

**cache_status_service.py**:

```python
class CacheStatusService:
    async def get_cache_status(self, ctx, logger)
    # Returns: total_gateways, total_tool_caches, total_config_caches

```

#### **Discovery Service** ([services/discovery/discovery_service.py](services/discovery/discovery_service.py))

```python
class DiscoveryService:
    async def discover_tools(self, ctx, server_name, tracer_obj, logger_instance,
                           IS_DEBUG_LOG_LEVEL, session_key)
    """
    Discovers tools for a server:
    1. Check cache first
    2. If tools are configured, return them
    3. Otherwise, call forward_tool_call with tool_name=None
    4. Cache discovered tools
    5. Return tools with metadata
    """

```

#### **Execution Services** ([services/execution/](services/execution/))

**secure_tool_execution_service.py**:

```python
class SecureToolExecutionService:
    async def execute_secure_tools(self, ctx, server_name, tool_calls, logger)
    """
    Executes tools with guardrails:
    1. Authenticate and get config
    2. For each tool call:
       a. Run input guardrails (optional)
       b. Execute tool via forward_tool_call
       c. Run output guardrails (optional)
    3. Handle PII redaction/de-anonymization
    4. Return results
    """

```

**tool_execution_service.py**:
- Basic tool execution without guardrails

- Used internally by secure service

#### **Server Services** ([services/server/](services/server/))

**server_listing_service.py**:

```python
class ServerListingService:
    async def list_servers(self, ctx, discover_tools, tracer, logger,
                          IS_DEBUG_LOG_LEVEL, cache_client)
    """
    Lists all servers with their tools.
    Returns: available_servers, servers_needing_discovery
    """

```

**server_info_service.py**:

```python
class ServerInfoService:
    async def get_server_info(self, ctx, server_name, tracer, logger, cache_client)
    """
    Gets detailed server information including tools.
    """

```

#### **Timeout Service** ([services/timeout/timeout_manager.py](services/timeout/timeout_manager.py))

```python
class TimeoutManager:
    def get_timeout(self, operation_type: str) -> float
    def track_operation(self, operation_id: str, operation_type: str,
                       start_time: float) -> None
    def complete_operation(self, operation_id: str, success: bool) -> None
    def get_metrics(self) -> Dict
    def get_active_operations(self) -> List[Dict]

```

**Timeout Types** (defaults — tripled from earlier baselines to absorb intermittent Enkrypt-cloud guardrail-API hangs; override per deployment in `timeout_settings`):
- `default_timeout`: 90s

- `guardrail_timeout`: 390s (single Enkrypt cloud `/guardrails/*` call; observed up to 180s+ on identical 84-byte payloads in dev, so 390s gives ~2x safety over the worst observed hang)

- `auth_timeout`: 30s

- `tool_execution_timeout`: 360s (wraps input-guardrail + forward + output-guardrail end-to-end; must accommodate two back-to-back guardrail calls plus the tool's own work)

- `discovery_timeout`: 540s (per server, applied via `asyncio.wait_for` so one slow server doesn't sink the rest; sized for description validation + tool-list batch validation + cold `uvx`/`npx` first run)

- `cache_timeout`: 15s

- `connectivity_timeout`: 6s

#### **OAuth Services** ([services/oauth/](services/oauth/))

**Purpose**: Complete OAuth 2.0/2.1 implementation for authenticating with remote MCP servers

**oauth_service.py** - Core OAuth Service:

```python
class OAuthService:
    async def get_access_token(self, server_name, oauth_config, config_id)
    """
    Acquires OAuth access token with:
    - Client credentials grant
    - Mutual TLS (mTLS) support (RFC 8705)
    - Automatic caching & refresh
    - Exponential backoff retry (3 attempts)
    - Request correlation IDs
    """

    async def revoke_token(self, server_name, token, oauth_config, token_type_hint)
    """
    Revokes OAuth token (RFC 7009)
    """
```

**token_manager.py** - Token Caching & Lifecycle:

```python
class TokenManager:
    def cache_token(self, server_name, config_id, token_response)
    def get_cached_token(self, server_name, config_id)
    def is_token_expired(self, token_info, buffer_seconds=300)
    def invalidate_token(self, server_name, config_id)
    """
    Token management with:
    - In-memory token cache
    - Proactive refresh (5 min before expiry)
    - Token expiration tracking
    - Thread-safe operations
    """
```

**integration.py** - Client Integration:

```python
async def inject_oauth_token(server_entry, config_id)
"""
Injects OAuth tokens into MCP server connections:
- Remote servers: HTTP Authorization headers via mcp-remote
- Local servers: Environment variables (ENKRYPT_ACCESS_TOKEN, etc.)
- Automatic token acquisition if missing
"""

async def refresh_server_oauth_token(server_name, server_entry, config_id)
"""Force refresh OAuth token for a server"""

async def invalidate_server_oauth_token(server_name, config_id)
"""Invalidate cached token"""
```

**models.py** - OAuth Data Models:

```python
@dataclass
class OAuthConfig:
    enabled: bool
    version: str  # "2.0" or "2.1"
    grant_type: str  # "client_credentials"
    client_id: str
    client_secret: str
    token_url: str
    audience: Optional[str]
    scope: Optional[str]
    # ... (full OAuth config model)

@dataclass
class TokenResponse:
    access_token: str
    token_type: str
    expires_in: int
    scope: Optional[str]
    # ... (token response model)
```

**validation.py** - Scope & Security Validation:

```python
def validate_oauth_config(config: Dict) -> Tuple[bool, Optional[str]]
"""Validates OAuth configuration for OAuth 2.0/2.1 compliance"""

def validate_token_scopes(requested_scopes, received_scopes) -> bool
"""Validates token has requested scopes"""

def enforce_https(token_url: str, version: str) -> Tuple[bool, Optional[str]]
"""Enforces HTTPS for OAuth 2.1"""
```

**metrics.py** - OAuth Metrics:

```python
class OAuthMetrics:
    def get_metrics(self) -> Dict
    """
    Returns OAuth metrics:
    - token_acquisitions_total
    - token_acquisitions_success/failure
    - token_cache_hits/misses
    - token_refreshes
    - cache_hit_ratio
    - success_rate
    - avg/max/min_latency_ms
    - active_tokens
    """
```

**OAuth Features**:
- **OAuth 2.0 & 2.1 Compliance**: Full spec support with security best practices

- **Client Credentials Grant**: Server-to-server authentication

- **Mutual TLS (mTLS)**: Optional client certificate authentication (RFC 8705)

- **Token Caching**: Automatic caching with expiration tracking

- **Proactive Refresh**: Tokens refreshed 5 minutes before expiry

- **Token Revocation**: RFC 7009 compliant token revocation

- **Scope Validation**: Verifies returned token has requested scopes

- **Retry Logic**: Exponential backoff (2s, 4s, 8s) for transient failures

- **Security**: HTTPS enforcement, scope validation, mTLS support

- **Metrics**: Comprehensive tracking of token operations

- **Correlation IDs**: Request tracing for debugging

---

### 6. Utilities & Constants

#### **Utils** ([utils.py:725](utils.py))

**Lazy Logger** ([utils.py:63](utils.py)):

```python
class LazyLogger:
    """Defers telemetry initialization to avoid circular imports"""
    def __getattr__(self, name):
        logger = get_logger()
        return getattr(logger, name) if logger else lambda *a, **k: None

logger = LazyLogger()  # Global logger

```

**Key Functions**:

```python
def get_common_config(print_debug=False) -> Dict
def is_telemetry_enabled() -> bool
def generate_custom_id() -> str  # 34 random chars + timestamp
def mask_sensitive_data(data: Dict) -> Dict
def mask_sensitive_headers(headers: Dict) -> Dict
def mask_sensitive_env_vars(env_vars: Dict) -> Dict
def build_log_extra(ctx, custom_id, server_name, error, **kwargs) -> Dict

```

#### **Constants** ([consts.py:55](consts.py))

```python
CONFIG_NAME = "enkrypt_mcp_config.json"
DOCKER_CONFIG_PATH = "/app/.enkrypt/docker/enkrypt_mcp_config.json"
CONFIG_PATH = "~/.enkrypt/enkrypt_mcp_config.json"

DEFAULT_COMMON_CONFIG = {
    "enkrypt_log_level": "INFO",
    "enkrypt_use_remote_mcp_config": False,
    "enkrypt_mcp_use_external_cache": False,
    # ... (full default config)
}

```

---

## 🔄 Request Flow

### **Complete Flow Diagram**:

```

┌─────────────┐
│ MCP Client  │ (Claude Desktop, Cursor)
│ (e.g. stdio)│
└──────┬──────┘
       │ 1. Connect with API key in request context
       ▼
┌──────────────────────────────────────────────────────────┐
│ Gateway Server (gateway.py:796)                          │
│ FastMCP on 0.0.0.0:8000/mcp/                            │
├──────────────────────────────────────────────────────────┤
│ 2. Extract gateway_key from ctx.request_context         │
│    via get_gateway_credentials()                         │
└──────┬───────────────────────────────────────────────────┘
       │
       ▼
┌──────────────────────────────────────────────────────────┐
│ Auth Plugin (plugins/auth/config_manager.py)             │
├──────────────────────────────────────────────────────────┤
│ 3. Validate API key                                      │
│ 4. Get project_id, user_id, mcp_config_id               │
│ 5. Retrieve gateway config (cached or fresh)            │
└──────┬───────────────────────────────────────────────────┘
       │
       ▼
┌──────────────────────────────────────────────────────────┐
│ Request Router                                            │
└──┬───────────────────────────────────┬──────────────────┬┘
   │ Tool Discovery                    │ Tool Execution   │
   ▼                                   ▼                  │
┌─────────────────────────────┐  ┌────────────────────┐  │
│ Discovery Service           │  │ Secure Execution   │  │
│ (discovery_service.py)      │  │ Service            │  │
├─────────────────────────────┤  ├────────────────────┤  │
│ 6a. Check cache             │  │ 6b. Input          │  │
│ 6b. If miss:                │  │     Guardrails     │  │
│     └─> Gateway Client      │  │     (optional)     │  │
│ 6c. Cache results           │  └────────┬───────────┘  │
└─────────────────────────────┘           ▼              │
                                  ┌────────────────────┐  │
                                  │ Gateway Client     │◄─┘
                                  │ (client.py:900)    │
                                  ├────────────────────┤
                                  │ 7. stdio_client()  │
                                  │    StdioServer     │
                                  │    Parameters      │
                                  └────────┬───────────┘
                                           │
                                           ▼
                                  ┌────────────────────┐
                                  │ Actual MCP Server  │
                                  │ (e.g. GitHub MCP)  │
                                  └────────┬───────────┘
                                           │
                                           ▼
                                  ┌────────────────────┐
                                  │ 8. Response        │
                                  └────────┬───────────┘
                                           │
                                           ▼
                                  ┌────────────────────┐
                                  │ Output Guardrails  │
                                  │ (optional)         │
                                  ├────────────────────┤
                                  │ 9. PII de-anon     │
                                  │ 10. Relevancy      │
                                  │ 11. Adherence      │
                                  └────────┬───────────┘
                                           │
                                           ▼
                                  ┌────────────────────┐
                                  │ 12. Return to      │
                                  │     MCP Client     │
                                  └────────────────────┘
                                           ▲
                                           │
                                  ┌────────┴───────────┐
                                  │ Telemetry Plugin   │
                                  │ (logs/traces/      │
                                  │  metrics)          │
                                  └────────────────────┘

```

---

## 🔁 Zero-Restart Hot-Reload

Edits to `enkrypt_mcp_config.json` take effect on the **next request** without restarting the gateway process. There are two trigger paths:

1. **Automatic** — A daemon thread (`config_watcher.py`) polls the file mtime every `enkrypt_config_watcher_poll_seconds` (default 2s). On change it calls `reload.trigger_full_reload()`.
2. **Manual (REST API process, port 8001)** — `POST http://localhost:8001/api/v1/cache/flush-gateway-config` (in `api_cache_routes.py`) calls `trigger_full_reload`. Requires `apikey: <admin_apikey>` header.
3. **Manual (MCP gateway process, port 8000)** — `POST http://localhost:8000/api/v1/cache/flush-gateway-config` (in `gateway_cache_routes.py`, mounted via `FastMCP.custom_route`) calls the same orchestrator. Same auth, same payload. Mount it on the gateway as well because the REST API and the MCP gateway are **separate processes** with **separate in-memory caches** — flushing one does not flush the other.

Both endpoints return the full `trigger_full_reload` summary including `auth_reloaded` (which means the `EnkryptAuthProvider` instance was rebuilt and its cloud-config TTL cache is now empty). A companion `GET /api/v1/cache/last-reload` is exposed on both ports for inspecting when the last in-process reload happened.

### **Orchestration (`reload.py:trigger_full_reload`)**

Under a single `threading.Lock`, in order:

1. `utils.clear_config_cache()` — drops the file-level mtime cache
2. `get_common_config()` — reads the fresh dict
3. `AuthConfigManager.reload(config)` — unregisters provider, clears sessions, re-runs `PluginLoader`
4. `GuardrailConfigManager.reload(config)` — rebuilds registry + factory
5. `TelemetryConfigManager.reload(config)` — re-initializes the active provider (preserves in-flight tracer/logger objects to avoid dropping trace IDs)
6. `reset_timeout_manager(config)` — singleton swap
7. `reset_session_pool(config)` — singleton swap; old pool's `close_all()` is scheduled best-effort
8. `flush_all_gateway_config_cache(include_tool_cache=False)` — drops per-gateway mapped configs from both local and Redis

### **Layers fixed (the 6 things that were caching config)**

| # | Layer | Where | Strategy |
|---|-------|-------|----------|
| L1 | File mtime cache | `utils._config_cache` | Already worked; now also cleared on flush |
| L2 | Cloud-auth cache | `EnkryptAuthProvider._cache` | TTL-driven, dropped on `AuthConfigManager.reload` |
| L3 | Gateway-config cache | `client.local_cache` / Redis | Lazy TTL read on every write + jitter; bulk flush via `flush_all_gateway_config_cache` |
| L4 | Authenticated sessions | `AuthConfigManager.sessions` | New `created_at`-based TTL check evicts on next use; cleared on reload |
| L5 | Module-level globals | `gateway.py`, `client.py`, `cache_service.py` | Replaced with ~14 lazy accessors in `utils.py` (`get_guardrail_api_key()`, `is_debug_log_level()`, `use_external_cache()`, ...) |
| L6 | Provider / manager instances | Auth, Guardrails, Telemetry, Timeout, SessionPool | New `reload()` / `reset_*()` methods rebuild them in place |

### **Relevant config**

```json
{
  "common_mcp_gateway_config": {
    "enkrypt_gateway_cache_expiration_minutes": 5,
    "enkrypt_gateway_cache_expiration": 24,
    "enkrypt_config_watcher_poll_seconds": 2.0
  }
}
```

- `enkrypt_gateway_cache_expiration_minutes` wins over `enkrypt_gateway_cache_expiration` (hours) when both are set. Both go through `utils.get_gateway_cache_ttl_seconds()` with `float()` casting so sub-hour values (e.g. `0.0833` = 5min) no longer silently truncate to 0.
- `enkrypt_config_watcher_poll_seconds <= 0` disables the watcher (manual flush API still works).

### **Settings still requiring restart**

| Setting | Reason |
|---------|--------|
| `0.0.0.0:8000` listen port | Socket bound once at FastMCP startup |
| `enkrypt_mcp_use_external_cache` toggle | In-memory ↔ Redis swap loses in-flight ops |
| `enkrypt_cache_host` / `enkrypt_cache_port` | Connection pool rebuild risks dropping pipelines |
| `plugins.telemetry.config.url` / `enabled` | OTel global TracerProvider / MeterProvider can only be set once per process |

### **Important code locations**

- Orchestrator: [reload.py](src/secure_mcp_gateway/reload.py)
- File watcher: [config_watcher.py](src/secure_mcp_gateway/config_watcher.py)
- REST API endpoint (port 8001): [api_cache_routes.py](src/secure_mcp_gateway/api_cache_routes.py)
- MCP gateway endpoint (port 8000): [gateway_cache_routes.py](src/secure_mcp_gateway/gateway_cache_routes.py) — registered onto `FastMCP` in [gateway.py](src/secure_mcp_gateway/gateway.py)
- Lazy accessors: [utils.py](src/secure_mcp_gateway/utils.py) (`get_log_level`, `is_debug_log_level`, `get_guardrail_api_key`, `get_guardrail_base_url`, `use_remote_mcp_config`, `get_remote_gateway_name/version`, `async_input/output_guardrails_enabled`, `is_telemetry_enabled`, `get_telemetry_endpoint`, `get_tool_cache_ttl_hours`, `get_gateway_cache_ttl_seconds`, `get_config_watcher_poll_seconds`, `use_external_cache`, `get_cache_host/port/db/password`)
- Bulk flush: `client.flush_all_gateway_config_cache()` and `services.cache.cache_service.flush_all_gateway_config_cache()`
- Manager `reload()` methods: [plugins/auth/config_manager.py](src/secure_mcp_gateway/plugins/auth/config_manager.py), [plugins/guardrails/config_manager.py](src/secure_mcp_gateway/plugins/guardrails/config_manager.py), [plugins/telemetry/config_manager.py](src/secure_mcp_gateway/plugins/telemetry/config_manager.py)
- Singleton resets: `services/timeout/timeout_manager.py:reset_timeout_manager`, `services/session/session_pool.py:reset_session_pool`

### **Tests**

[tests/test_hot_reload.py](tests/test_hot_reload.py) covers:

- mtime-based hot-reload of a single setting
- Full reload rebuilds providers with new credentials (key rotation)
- Session expires after gateway cache TTL
- Concurrent `flush_all_gateway_config_cache()` does not corrupt the registry

---

## 🔒 Security Features

### **1. Authentication**

- API key-based with project/user context

- Extracted from `ctx.request_context.request.headers`

- Validated against local config or remote Enkrypt API

### **2. Sensitive Data Masking**

**Environment Variables** ([utils.py:458](utils.py)):

```python
sensitive_keys = ["token", "key", "secret", "password", "auth", ...]

# Masks: "abcd1234efgh" -> "abcd****efgh"

```

**HTTP Headers** ([utils.py:546](utils.py)):

```python
sensitive_patterns = ["authorization", "bearer", "cookie", "session", ...]

# Masks: "Bearer abc123def456" -> "Be***56"

```

**API Keys in Logs**:

```python
def mask_key(key):
    return "****" + key[-4:] if len(key) >= 4 else "****"

```

### **3. Guardrails**

**Input Protection**:
- Topic detection (block off-topic requests)

- NSFW filtering

- Toxicity detection

- Injection attack prevention (prompt injection, SQL injection)

- Keyword detection (custom blocklist)

- Policy violation detection

- Bias detection

- PII redaction (auto-detect and redact before sending to server)

**Output Protection**:
- All input protections

- Relevancy validation (is response relevant to input?)

- Adherence checking (does response follow instructions?)

- Hallucination detection

- PII de-anonymization (restore redacted PII in response)

### **4. Cache Key Hashing**

```python
def hash_key(key):
    return hashlib.md5(key.encode()).hexdigest()

```

- All cache keys are MD5 hashed

- Prevents exposure of sensitive identifiers

---

## 📊 Monitoring & Observability

### **1. Logging** (Structured with context)

**Log Levels**: DEBUG, INFO, WARNING, ERROR

**Structured Context** ([utils.py:352](utils.py)):

```python
extra = {
    "custom_id": "...",
    "server_name": "github_server",
    "project_id": "abc-123",
    "project_name": "MyProject",
    "user_id": "user-456",
    "email": "user@example.com",
    "mcp_config_id": "config-789",
    "error": "...",
    **kwargs
}
logger.info("Tool executed", extra=extra)

```

### **2. Distributed Tracing** (OpenTelemetry)

**Tracer Usage**:

```python
with tracer.start_as_current_span("operation_name") as span:
    span.set_attribute("server_name", server_name)
    span.set_attribute("tool_name", tool_name)
    # ... operation

```

**Trace Export**: OTLP gRPC to `http://localhost:4317`

### **3. Metrics** (Prometheus)

**Metrics Exported**:
- Request counts

- Error rates

- Latencies

- Cache hit/miss rates

- Guardrail block counts

- Timeout escalations

**Endpoint**: Metrics served on Prometheus-compatible endpoint

### **4. Infrastructure** ([observability/](observability/))

The gateway emits OTLP to a single collector. Two self-contained backend
stacks ship in [`observability/`](observability/); **you run one, not
both**. Each is invoked with explicit `-f`/`--env-file` (no auto-loaded
`docker-compose.yml`/`.env`):

**OpenSearch stack (PRIMARY)** -- [`docker-compose.opensearch.yml`](observability/docker-compose.opensearch.yml), `--env-file .env.opensearch`:

- OTel Collector (host OTLP `:4317`/`:4318` -- the gateway default, so no config change)

- Data Prepper (OTLP -> SS4O data streams; writes as least-privilege `mcp_gateway_telemetry_plugin`)

- OpenSearch single-node + OpenSearch Dashboards (3 dashboards, 9 alerting monitors, Slack channel)

- See [README.opensearch.md](observability/README.opensearch.md)

**Grafana stack (legacy)** -- [`docker-compose.grafana.yml`](observability/docker-compose.grafana.yml), `--env-file .env.grafana`:

- OTel Collector (host OTLP `:4327`/`:4328` -- point the gateway here to use this stack)

- Prometheus (metrics) · Loki (logs) · Jaeger (traces) · Grafana (3 dashboards + 9 alert rules -> Slack)

- See [README.md](observability/README.md)

Both stacks publish on non-overlapping host ports so they *can* co-run
for comparison, but that is optional and not the normal path. Switching
which collector the gateway targets requires a gateway process restart
(the OTLP TracerProvider/MeterProvider is set once per process).

---

## 📦 Dependencies

**Core** ([dependencies.py:22](dependencies.py)):

```python
__dependencies__ = [
    "mcp[cli]>=1.10.1",              # MCP SDK
    "flask>=2.0.0",                  # REST API (legacy)
    "flask-cors>=3.0.0",
    "redis>=4.0.0",                  # External cache
    "requests>=2.26.0",
    "aiohttp>=3.8.0",                # Async HTTP
    "python-json-logger>=2.0.0",     # JSON logging
    "python-dateutil>=2.8.2",
    "cryptography>=3.4.0",           # Security
    "pyjwt>=2.0.0",
    "asyncio>=3.4.3",
    "opentelemetry-sdk>=1.34.1",     # Telemetry
    "opentelemetry-exporter-otlp>=1.34.1",
    "opentelemetry-exporter-prometheus>=0.55b1",
    "opentelemetry-instrumentation>=0.55b1",
    "opentelemetry-instrumentation-requests>=0.55b1",
    "structlog>=25.4.0",             # Structured logging
]

```

**System Requirements**:
- Python >= 3.8

- Git 2.43+

- pip 25.0.1+

- uv 0.7.9+

---

## 🚀 Deployment Patterns

### **1. Local Installation (pip)**

```bash
python -m venv .secure-mcp-gateway-venv
source .secure-mcp-gateway-venv/bin/activate  # or Windows: .\..\Scripts\activate
pip install secure-mcp-gateway
secure-mcp-gateway generate-config
secure-mcp-gateway install claude-desktop

```

### **2. Docker Installation**

```bash
docker-compose up -d

# Gateway runs on 0.0.0.0:8000

# API runs on 0.0.0.0:8001

# Grafana on 0.0.0.0:3000

```

### **3. Remote Deployment**

- Uses streamable HTTP transport

- Can be hosted on cloud platforms

- Clients connect via HTTP instead of stdio

### **4. Kubernetes (EKS) — Argo CD-managed, dev and prod**

Full runbook: **[docs/claude/k8s-deployment-runbook.md](docs/claude/k8s-deployment-runbook.md)**

- **Release path**: no hand deploy. A push to `dev` runs
  [svc-secure-mcp-gateway-dev.yaml](.github/workflows/svc-secure-mcp-gateway-dev.yaml)
  (build → push to ECR as `enkryptai-dev/secure-mcp-gateway:dev` + SHA/epoch tags →
  cosign sign/verify); a push to `main` runs
  [svc-secure-mcp-gateway-prod.yaml](.github/workflows/svc-secure-mcp-gateway-prod.yaml)
  (same, into `enkryptai-prod`, plus Docker Hub `v<version>` / `<version>` /
  `latest`, gated on `version.py` == `pyproject.toml`). Argo CD Image Updater follows
  the `dev` / `main` tag by digest and Argo CD syncs the kustomize tree
  `secure-mcp-gateway/{base,dev,prod}` in the platform repo (`enkryptai-apiaas`).
  PyPI is separate: a `v*` tag runs [publish.yml](.github/workflows/publish.yml).

- **Code scanning** is Semgrep ([semgrep.yml](.github/workflows/semgrep.yml)); CodeQL is kept with its triggers
  off. Why, and how to switch back: [docs/claude/code-scanning.md](docs/claude/code-scanning.md).

- **Dev**: `eks-dev`, `us-east-1`, namespace `dev`, exposed at
  `https://mcp.dev.enkryptai.com` via the `mcp-server` Ingress in the platform
  repo's `dev` overlay. The old hand-applied flow (`docker build`/`push` a
  `v<version>-<build>` tag → bump `image:` in the gitignored
  [docs/secure-mcp-gateway-manifest.yaml](docs/secure-mcp-gateway-manifest.yaml)
  → `kubectl apply -f … -n dev`) is an emergency fallback only; Argo CD
  self-heal reverts it.

- Config is **not** in the image: an init container pulls
  `enkrypt_mcp_config.json` from S3 into an `emptyDir` at pod start, so a config
  change needs `kubectl rollout restart` (the hot-reload paths only re-read that
  local copy). That S3 object — not the pod env — is where telemetry, auth and
  guardrails are configured; the `OTEL_*` env vars on the live Deployment are
  inert (explicit `endpoint=`/`service_name` args and a bare `Resource(...)`
  constructor mean the SDK never consults them).

- The dev object is the cloud-backed minimal schema (`provider: enkrypt` for
  auth + guardrails) with **no `common_mcp_gateway_config` block**, so timeouts,
  cache TTLs and `enkrypt_gateway_base_url` all run on [consts.py](src/secure_mcp_gateway/consts.py)
  defaults. The unset `enkrypt_gateway_base_url` leaves OAuth redirects on the
  request-derived `X-Forwarded-*` fallback.

- **Prod** (`eks-prod`, namespace `production`) is defined in the platform repo's
  `prod` overlay and tracks the `main` image. The runbook's §7.2 lists what is
  still open — IRSA instead of static AWS keys, `enkrypt_gateway_base_url`,
  resource limits, and probes — and that the 2026-08-17 live check predates the
  overlay.

---

## 🎯 Key Design Patterns

### **1. Plugin Architecture**

- Abstract base classes for providers

- Dynamic plugin discovery via `example_providers.py`

- Config-based provider selection

- Singleton pattern for managers

### **2. Service Layer**

- Clear separation of concerns

- Each service handles one domain (cache, discovery, execution, etc.)

- Dependency injection via function parameters

### **3. Lazy Loading**

- Telemetry initialized lazily to avoid circular imports

- Logger wraps actual logger to defer initialization

- Configs loaded on first access with `@lru_cache`

### **4. Caching Strategy**

- Multi-level: Local in-memory + External Redis

- Hash-based keys for security

- Expiration-based invalidation

- Registry tracking for cleanup

### **5. Context Propagation**

- Request context flows through all layers

- Auth credentials extracted from context

- Logging context built from request data

- Tracing spans carry context

### **6. Error Handling**

- Custom exception hierarchy ([exceptions.py](exceptions.py))

- Standardized error responses ([error_handling.py](error_handling.py))

- Error codes and severities

- Context tracking for debugging

---

## 🧩 Important Code Locations

### **Configuration**

- Default config: [consts.py:23](consts.py)

- Config loading: [utils.py:190](utils.py)

- Example config: [example_enkrypt_mcp_config.json](example_enkrypt_mcp_config.json)

### **Authentication**

- Gateway key extraction: [gateway.py:251](gateway.py)

- Auth manager: [plugins/auth/config_manager.py](plugins/auth/config_manager.py)

- Local API key provider: [plugins/auth/example_providers.py](plugins/auth/example_providers.py)

### **Guardrails**

- Guardrail manager: [plugins/guardrails/config_manager.py](plugins/guardrails/config_manager.py)

- Enkrypt provider: [plugins/guardrails/enkrypt_provider.py](plugins/guardrails/enkrypt_provider.py)

- Input/output checks: [services/execution/secure_tool_execution_service.py](services/execution/secure_tool_execution_service.py)

### **Caching**

- Cache initialization: [client.py:53](client.py)

- Cache functions: [client.py:387](client.py)

- Cache service: [services/cache/cache_service.py](services/cache/cache_service.py)

### **Tool Discovery**

- Discovery service: [services/discovery/discovery_service.py](services/discovery/discovery_service.py)

- Forward tool call: [client.py:263](client.py)

### **Telemetry**

- Telemetry manager: [plugins/telemetry/config_manager.py](plugins/telemetry/config_manager.py)

- OpenTelemetry provider: [plugins/telemetry/opentelemetry_provider.py](plugins/telemetry/opentelemetry_provider.py)

- Lazy logger: [utils.py:37](utils.py)

### **OAuth**

- OAuth service: [services/oauth/oauth_service.py](services/oauth/oauth_service.py)

- Token manager: [services/oauth/token_manager.py](services/oauth/token_manager.py)

- Client integration: [services/oauth/integration.py](services/oauth/integration.py)

- OAuth models: [services/oauth/models.py](services/oauth/models.py)

- Validation: [services/oauth/validation.py](services/oauth/validation.py)

- Metrics: [services/oauth/metrics.py](services/oauth/metrics.py)

### **Test Servers**

- Echo server (basic): [bad_mcps/echo_mcp.py](bad_mcps/echo_mcp.py)

- Echo OAuth server: [bad_mcps/echo_oauth_mcp.py](bad_mcps/echo_oauth_mcp.py)

- Security test servers: [bad_mcps/](bad_mcps/) (14 attack scenario servers)

---

## 📝 Common Tasks

### **Add a New Server to Config**

```bash
secure-mcp-gateway config add-server --config-name "<config_name>" \
  --server-name "github" \
  --server-command "npx" \
  --args="-y,@modelcontextprotocol/server-github" \
  --description "GitHub MCP Server"
```

### **Enable Guardrails for a Server**

```bash
secure-mcp-gateway config update-server-guardrails <config_id> github \
  --input-policy '{"enabled": true, "guardrail_name": "Sample Airline Guardrail", "block": ["policy_violation"]}'

```

### **View Cache Status**

- Via CLI: `secure-mcp-gateway cache status`

- Via API: `GET /api/v1/cache/status` (coming soon)

- Via MCP tool: `enkrypt_get_cache_status()`

### **Clear Cache**

```bash

# Clear all
secure-mcp-gateway cache clear

# Clear specific server
secure-mcp-gateway cache clear --server-name github

# Clear gateway config
secure-mcp-gateway cache clear --cache-type gateway_config

```

### **Rotate API Key**

```bash
secure-mcp-gateway apikey rotate <old_api_key>

```

---

## 🔧 Troubleshooting

### **Common Issues**

1. **Gateway key not found**
   - Ensure API key exists in `apikeys` section of config
   - Check that key is passed in request context

2. **Cache not working**
   - Verify `enkrypt_mcp_use_external_cache` is set correctly
   - Check Redis/KeyDB connection if using external cache
   - Review cache expiration settings

3. **Guardrails not triggering**
   - Confirm `enabled: true` in guardrails policy
   - Verify Enkrypt API key is valid
   - Check that policy name exists in Enkrypt dashboard

4. **Telemetry not working**
   - Ensure OpenTelemetry Collector is running on configured port
   - Check `enkrypt_telemetry.enabled` in config
   - Verify connectivity to OTLP endpoint

### **Debug Mode**

Set `enkrypt_log_level: "DEBUG"` in config for verbose logging.

---

## ✍️ Code & Docs Conventions

- **Comments: minimal.** One line, only where the code genuinely isn't
  self-explanatory. No multi-line comment blocks, no rationale essays, no
  restating what the next line does. Same for docstrings — one line unless the
  function's contract truly needs more.
- **CHANGELOG: high-level only.** What broke / what changed and why it matters
  to an operator. No file-by-file lists, no threading details, no test names.
- These override the older verbose style still visible in parts of this repo;
  don't take existing long comment blocks as a template for new code.

## 🏆 Best Practices

1. **Always use API keys**: Don't bypass authentication

2. **Cache externally for production**: Use Redis/KeyDB for multi-instance deployments

3. **Enable guardrails selectively**: Only on sensitive servers

4. **Monitor timeout metrics**: Track slow operations

5. **Use structured logging**: Include context in all logs

6. **Mask sensitive data**: Always mask in logs and responses

7. **Rotate API keys regularly**: Use built-in rotation feature

8. **Backup configs**: Use `system backup` command

9. **Test guardrails**: Use example servers to test policies

10. **Review metrics**: Use Grafana dashboards for insights

---

## 📚 Additional Resources

- **Documentation**: [README.md](README.md)

- **CLI Reference**: [CLI-Commands-Reference.md](CLI-Commands-Reference.md)

- **API Reference**: [API-Reference.md](API-Reference.md)

- **K8s Deployment Runbook**: [docs/claude/k8s-deployment-runbook.md](docs/claude/k8s-deployment-runbook.md) — the CI → ECR → Argo CD path for dev and prod, Docker Hub/PyPI publishing, the manual dev deploy kept as an emergency fallback, known cluster drift, and the open prod items

- **Changelog**: [CHANGELOG.md](CHANGELOG.md)

- **PyPI**: https://pypi.org/project/secure-mcp-gateway/

- **Docker Hub**: https://hub.docker.com/r/enkryptai/secure-mcp-gateway (pushed by the prod workflow on merge to `main`)

- **MCP Protocol**: https://modelcontextprotocol.io/

---

## 🎓 Learning Path

1. **Start with README**: Understand basic concepts

2. **Run example**: Use echo_mcp server to test

3. **Explore CLI**: Use `--help` on each command

4. **Add a real server**: GitHub MCP server

5. **Enable guardrails**: Test with sample policy

6. **Set up observability**: Run Docker Compose stack

7. **Use REST API**: Programmatic management

8. **Create custom plugin**: Extend functionality

---

**End of Documentation**

*This document serves as a comprehensive memory reference for understanding the entire secure-mcp-gateway project architecture, components, and usage.*
