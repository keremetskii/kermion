"""Live MCP Client Transport Runtime (`stdio` + Streamable HTTP 2025-03-26..2026-07-28).

Implements zero-dependency, security-hardened JSON-RPC 2.0 MCP client transports:
1. `StdioMCPClient`:
   - `shell=False` subprocess execution with strict minimal environment allowlist
     (NEVER forwards host OPENAI_API_KEY / ANTHROPIC_API_KEY / AWS_* into child MCPs!).
   - Bounded stderr ring buffer & clean termination.
2. `StreamableHTTPMCPClient`:
   - Unified Streamable HTTP endpoint (`POST` accepting `application/json` & `text/event-stream`).
   - Handles both `2025-*` stateful `Mcp-Session-Id` and `2026-07-28` stateless headers.
   - Supports internal corporate CA bundles (`tls.ca_bundle`), mTLS (`tls.client_cert` + `client_key`),
     `${ENV_VAR}` header interpolation, and OAuth 2.1 M2M `client_credentials` (SEP-1046).
3. `LiveMCPManager`:
   - Connects to configured servers, discovers `tools/list`, runs poisoning scan + lockfile pinning,
     and builds drop-in `MCPConnectorAdapter` instances for `KermionEngine`.
"""

from __future__ import annotations

from collections import deque
import json
import os
import queue
import subprocess
import threading
import time
from typing import Any

import requests

from .config_io import resolve_env_vars
from .mcp_registry import (
    MCPConnectorAdapter,
    MCPServerConfig,
    MCPToolCallResult,
    MCPToolDescriptor,
    MCPToolGateway,
    scan_tool_for_poisoning,
)
from .models import EntityType


SAFE_INHERITED_ENV_VARS = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "HOME",
    "USER",
    "USERNAME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "PYTHONPATH",
)

MCP_PROTOCOL_VERSION = "2025-11-25"


def build_sanitized_subprocess_env(
    extra_env: dict[str, str],
    extra_inherit_keys: list[str] | None = None,
) -> dict[str, str]:
    """Build minimal least-privilege environment for stdio MCP child processes (OWASP MCP05)."""
    env: dict[str, str] = {}
    keys = set(SAFE_INHERITED_ENV_VARS) | set(extra_inherit_keys or [])
    for k in keys:
        val = os.environ.get(k)
        if val is not None and not val.strip().startswith("()"):
            env[k] = val
    for k, v in extra_env.items():
        env[k] = resolve_env_vars(v)
    return env


class StdioMCPClient:
    """Hardened newline-delimited JSON-RPC 2.0 MCP client over stdio subprocesses."""

    def __init__(self, server: MCPServerConfig) -> None:
        if not server.command:
            raise ValueError(f"Stdio MCP server '{server.id}' requires 'command'.")
        self.server = server
        self._proc: subprocess.Popen[str] | None = None
        self._req_id = 0
        self._stderr_ring: deque[str] = deque(maxlen=200)
        self._stderr_thread: threading.Thread | None = None
        self._stdout_queue: queue.Queue[str | None] = queue.Queue()
        self._stdout_thread: threading.Thread | None = None

    def connect(self) -> dict[str, Any]:
        env = build_sanitized_subprocess_env(self.server.env)
        self._stdout_queue = queue.Queue()
        self._proc = subprocess.Popen(
            [self.server.command, *self.server.args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            env=env,
            shell=False,
        )
        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stderr_thread.start()
        self._stdout_thread = threading.Thread(target=self._drain_stdout, daemon=True)
        self._stdout_thread.start()

        init_res = self._rpc(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "kermion", "version": "0.1.0"},
            },
        )
        self._notify("notifications/initialized", {})
        return init_res

    def _drain_stderr(self) -> None:
        if not self._proc or not self._proc.stderr:
            return
        for line in self._proc.stderr:
            self._stderr_ring.append(line.rstrip())

    def _drain_stdout(self) -> None:
        if not self._proc or not self._proc.stdout:
            return
        try:
            for line in self._proc.stdout:
                self._stdout_queue.put(line)
        finally:
            self._stdout_queue.put(None)

    def _notify(self, method: str, params: dict[str, Any]) -> None:
        if not self._proc or not self._proc.stdin:
            raise RuntimeError("StdioMCPClient is not connected.")
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        self._proc.stdin.write(json.dumps(msg, separators=(",", ":")) + "\n")
        self._proc.stdin.flush()

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._proc or not self._proc.stdin or not self._proc.stdout:
            raise RuntimeError("StdioMCPClient is not connected.")
        self._req_id += 1
        rid = self._req_id
        msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
        self._proc.stdin.write(json.dumps(msg, separators=(",", ":")) + "\n")
        self._proc.stdin.flush()

        deadline = time.monotonic() + self.server.timeout_seconds
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"MCP RPC '{method}' timed out after {self.server.timeout_seconds}s.")
            try:
                line = self._stdout_queue.get(timeout=remaining)
            except queue.Empty:
                raise TimeoutError(f"MCP RPC '{method}' timed out after {self.server.timeout_seconds}s.") from None
            if line is None:
                stderr_tail = "\n".join(self._stderr_ring)
                raise RuntimeError(f"MCP server '{self.server.id}' closed stdout unexpectedly. stderr:\n{stderr_tail}")
            line = line.strip()
            if not line:
                continue
            try:
                frame = json.loads(line)
            except json.JSONDecodeError:
                continue
            if frame.get("id") == rid:
                if "error" in frame:
                    raise RuntimeError(f"MCP RPC error ({method}): {frame['error']}")
                return frame.get("result") or {}

    def list_tools(self) -> list[MCPToolDescriptor]:
        res = self._rpc("tools/list", {})
        tools: list[MCPToolDescriptor] = []
        for t in res.get("tools", []):
            tools.append(
                MCPToolDescriptor(
                    server_id=self.server.id,
                    name=str(t["name"]),
                    description=str(t.get("description", "")),
                    input_schema=dict(t.get("inputSchema") or {}),
                    output_schema=t.get("outputSchema"),
                    annotations=dict(t.get("annotations") or {}),
                )
            )
        return tools

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> MCPToolCallResult:
        res = self._rpc("tools/call", {"name": tool_name, "arguments": arguments})
        return MCPToolCallResult(
            content=list(res.get("content") or []),
            structured_content=res.get("structuredContent"),
            is_error=bool(res.get("isError", False)),
        )

    def close(self) -> None:
        if self._proc:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                self._proc.kill()
            finally:
                self._proc = None


class StreamableHTTPMCPClient:
    """MCP Streamable HTTP client (2025-03-26..2026-07-28) with mTLS, Corp CA & OAuth2 M2M."""

    def __init__(self, server: MCPServerConfig) -> None:
        if not server.url:
            raise ValueError(f"HTTP MCP server '{server.id}' requires 'url'.")
        self.server = server
        self._session = requests.Session()
        self._session_id: str | None = None
        self._req_id = 0
        self._oauth_token: str | None = None
        self._configure_tls()

    def _configure_tls(self) -> None:
        ca_bundle = self.server.tls.get("ca_bundle")
        if ca_bundle:
            self._session.verify = resolve_env_vars(str(ca_bundle))
        client_cert = self.server.tls.get("client_cert")
        client_key = self.server.tls.get("client_key")
        if client_cert and client_key:
            self._session.cert = (resolve_env_vars(str(client_cert)), resolve_env_vars(str(client_key)))
        elif client_cert:
            self._session.cert = resolve_env_vars(str(client_cert))

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        }
        for k, v in self.server.headers.items():
            headers[k] = resolve_env_vars(v)
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        if self._oauth_token and "Authorization" not in headers:
            headers["Authorization"] = f"Bearer {self._oauth_token}"
        return headers

    def _acquire_oauth2_m2m_if_configured(self) -> None:
        auth = self.server.auth
        if auth.get("type") != "oauth2_client_credentials":
            return
        token_url = resolve_env_vars(str(auth["token_url"]))
        data = {
            "grant_type": "client_credentials",
            "client_id": resolve_env_vars(str(auth["client_id"])),
        }
        if auth.get("client_secret"):
            data["client_secret"] = resolve_env_vars(str(auth["client_secret"]))
        if auth.get("scopes"):
            data["scope"] = " ".join(auth["scopes"])
        if auth.get("resource"):
            data["resource"] = str(auth["resource"])
        r = self._session.post(token_url, data=data, timeout=self.server.timeout_seconds)
        r.raise_for_status()
        self._oauth_token = r.json()["access_token"]

    def connect(self) -> dict[str, Any]:
        self._acquire_oauth2_m2m_if_configured()
        return self._rpc(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "kermion", "version": "0.1.0"},
            },
        )

    def _parse_sse_or_json(self, resp: requests.Response, rid: int) -> dict[str, Any]:
        ctype = resp.headers.get("Content-Type", "").lower()
        if "text/event-stream" in ctype:
            for raw_line in resp.text.splitlines():
                if raw_line.startswith("data:"):
                    chunk = raw_line[5:].strip()
                    if not chunk:
                        continue
                    frame = json.loads(chunk)
                    if frame.get("id") == rid:
                        if "error" in frame:
                            raise RuntimeError(f"MCP SSE RPC error: {frame['error']}")
                        return frame.get("result") or {}
            raise RuntimeError("No matching JSON-RPC frame in Streamable HTTP SSE response.")
        frame = resp.json()
        if "error" in frame:
            raise RuntimeError(f"MCP HTTP RPC error: {frame['error']}")
        return frame.get("result") or {}

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        assert self.server.url is not None
        self._req_id += 1
        rid = self._req_id
        payload = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
        resp = self._session.post(
            self.server.url,
            headers=self._build_headers(),
            json=payload,
            timeout=self.server.timeout_seconds,
        )
        resp.raise_for_status()
        if "Mcp-Session-Id" in resp.headers:
            self._session_id = resp.headers["Mcp-Session-Id"]
        return self._parse_sse_or_json(resp, rid)

    def list_tools(self) -> list[MCPToolDescriptor]:
        res = self._rpc("tools/list", {})
        return [
            MCPToolDescriptor(
                server_id=self.server.id,
                name=str(t["name"]),
                description=str(t.get("description", "")),
                input_schema=dict(t.get("inputSchema") or {}),
                output_schema=t.get("outputSchema"),
                annotations=dict(t.get("annotations") or {}),
            )
            for t in res.get("tools", [])
        ]

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> MCPToolCallResult:
        res = self._rpc("tools/call", {"name": tool_name, "arguments": arguments})
        return MCPToolCallResult(
            content=list(res.get("content") or []),
            structured_content=res.get("structuredContent"),
            is_error=bool(res.get("isError", False)),
        )

    def close(self) -> None:
        self._session.close()


class LiveMCPManager:
    """Lifecycle manager connecting MCP servers and building vetted `MCPConnectorAdapter`s."""

    def __init__(self, gateway: MCPToolGateway) -> None:
        self.gateway = gateway
        self._clients: dict[str, StdioMCPClient | StreamableHTTPMCPClient] = {}

    def connect_server(self, server_id: str) -> list[MCPToolDescriptor]:
        srv = self.gateway.servers[server_id]
        client: StdioMCPClient | StreamableHTTPMCPClient
        if srv.transport == "stdio":
            client = StdioMCPClient(srv)
        else:
            client = StreamableHTTPMCPClient(srv)
        client.connect()
        self._clients[server_id] = client
        return client.list_tools()

    def build_vetted_adapters(
        self,
        server_id: str,
        auto_pin_tofu: bool = False,
        default_entity_types: tuple[EntityType, ...] = (EntityType.IP, EntityType.DOMAIN, EntityType.CVE),
    ) -> tuple[list[MCPConnectorAdapter], list[str]]:
        """Discover tools, enforce ACL + poisoning scan + manifest pin, and emit ready adapters."""
        srv = self.gateway.servers[server_id]
        tools = self.connect_server(server_id)
        client = self._clients[server_id]
        adapters: list[MCPConnectorAdapter] = []
        warnings: list[str] = []

        for tool in tools:
            acl_ok, acl_msg = self.gateway.is_tool_permitted_by_acl(srv, tool.name)
            if not acl_ok:
                warnings.append(acl_msg)
                continue

            poisoned, hits = scan_tool_for_poisoning(tool, self.gateway.policy)
            if poisoned:
                warnings.append(f"Quarantined poisoned tool '{server_id}:{tool.name}': {hits}")
                continue

            if auto_pin_tofu:
                self.gateway.pin_store.pin_tool(tool, pinned_by="tofu_approved")

            pin_ok, pin_msg = self.gateway.pin_store.verify_tool(tool, mode=srv.schema_pin_mode)
            if not pin_ok:
                warnings.append(pin_msg)
                continue

            tool_pol = srv.tools.get(tool.name)
            supported = tuple(tool_pol.accepts_entity_types) if (tool_pol and tool_pol.accepts_entity_types) else default_entity_types

            def _make_invoker(c: StdioMCPClient | StreamableHTTPMCPClient):
                return lambda _sid, tname, args: c.call_tool(tname, args)

            arg_builder = None
            if tool_pol and tool_pol.arg_template:
                from .mcp_registry import build_args_from_template

                tpl = dict(tool_pol.arg_template)
                arg_builder = lambda et, val, _tpl=tpl: build_args_from_template(_tpl, et, val)

            adapters.append(
                MCPConnectorAdapter(
                    gateway=self.gateway,
                    server_id=server_id,
                    tool=tool,
                    invoker=_make_invoker(client),
                    supported_types=supported,
                    arg_builder=arg_builder,
                )
            )
        return adapters, warnings

    def close_all(self) -> None:
        for c in self._clients.values():
            c.close()
        self._clients.clear()
