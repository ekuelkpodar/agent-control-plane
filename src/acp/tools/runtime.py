"""Tool runtimes with enforced boundaries.

``HttpToolExecutor``
    Calls an HTTP API on the tool's behalf. Egress is deny-by-default: the
    target host must be on the tool's own allowlist (part of its sealed
    definition) and, if one is configured, on the deployment-wide allowlist.
    Private, loopback, link-local and cloud-metadata addresses are refused,
    and redirects are not followed. The brokered credential is attached here,
    server-side. The connection is made to the address that was checked (the
    hostname is used only for the Host header, SNI and certificate
    verification), so a DNS answer that changes after the check is not used.

``SandboxedToolExecutor``
    Runs a Python entry point in a separate process with CPU, memory, file
    and process limits, an empty environment, a throwaway working directory
    and, where the kernel allows it, no network. This is process-level
    containment for semi-trusted code. It is not a microVM: for hostile code
    run the worker under gVisor/Kata (see the Helm chart's ``runtimeClassName``).

``McpToolExecutor``
    Calls a tool on a remote Model Context Protocol server through the same
    egress controls, optionally pinned to the definition that was reviewed.

``DispatchingToolExecutor``
    Chooses by the tool's metadata: ``http`` -> HTTP, ``mcp`` -> MCP,
    ``sandbox`` -> sandbox, otherwise the in-process registry of built-ins.
"""

from __future__ import annotations

import contextlib
import fnmatch
import ipaddress
import json
import logging
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
from typing import Any
from urllib.parse import urlsplit

from acp.tools import LocalFunctionToolExecutor, ToolExecutor

log = logging.getLogger(__name__)


class EgressDenied(Exception):
    pass


def _host_allowed(host: str, patterns: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(fnmatch.fnmatchcase(host, p.lower().strip()) for p in patterns if p.strip())


def _public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                or ip.is_reserved or ip.is_unspecified)


def check_egress(url: str, tool_hosts: list[str], global_hosts: list[str], *,
                 allow_private: bool = False, allow_http: bool = False,
                 resolver=socket.getaddrinfo) -> tuple[str, str, int]:
    """Validate a destination. Returns (host, checked ip, port) or raises EgressDenied."""
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise EgressDenied(f"unsupported URL: {url!r}")
    if parts.scheme == "http" and not allow_http:
        raise EgressDenied("plain HTTP egress is not allowed for this tool")
    if parts.username or parts.password:
        raise EgressDenied("credentials in the URL are not allowed")
    host = parts.hostname
    if not tool_hosts:
        raise EgressDenied("tool declares no egress allowlist (deny by default)")
    if not _host_allowed(host, tool_hosts):
        raise EgressDenied(f"host {host!r} is not on the tool's egress allowlist")
    if global_hosts and not _host_allowed(host, global_hosts):
        raise EgressDenied(f"host {host!r} is not on the deployment egress allowlist")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise EgressDenied(f"could not resolve {host!r}: {exc}") from exc
    addresses = [info[4][0] for info in infos]
    if not addresses:
        raise EgressDenied(f"{host!r} resolved to no address")
    if not allow_private:
        for address in addresses:
            if not _public(address):
                raise EgressDenied(
                    f"{host!r} resolves to non-public address {address} (SSRF protection)")
    return host, addresses[0], port


def pin_address(url: str, host: str, ip: str, port: int) -> tuple[str, dict]:
    """The URL rewritten to the checked IP, and the request extensions that keep
    TLS (SNI and certificate verification) bound to the original hostname."""
    parts = urlsplit(url)
    literal = f"[{ip}]" if ":" in ip else ip
    target = parts._replace(netloc=f"{literal}:{port}").geturl()
    extensions = {"sni_hostname": host} if parts.scheme == "https" else {}
    return target, extensions


class HttpToolExecutor(ToolExecutor):
    def __init__(self, settings, *, client_factory=None, resolver=socket.getaddrinfo):
        self._settings = settings
        self._global = [h for h in settings.tool_egress_allowed_hosts.split(",") if h.strip()]
        self._client_factory = client_factory
        self._resolver = resolver

    def _client(self, host: str, ip: str, port: int, scheme: str):
        import httpx

        if self._client_factory is not None:
            return self._client_factory(host, ip, port)
        return httpx.Client(timeout=self._settings.tool_http_timeout_seconds,
                            follow_redirects=False, trust_env=False)

    def send(self, method: str, url: str, egress: dict, *, headers: dict, json_body: Any = None,
             params: dict | None = None) -> tuple[int, Any, bytes, str, str]:
        """One governed request: egress check, connection pinned to the checked
        address, no redirects, capped response. Returns (status, response
        headers, body, host, ip)."""
        method = method.upper()
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            raise EgressDenied(f"unsupported HTTP method {method!r}")
        host, ip, port = check_egress(
            url, list(egress.get("allowed_hosts") or []), self._global,
            allow_private=self._settings.tool_egress_allow_private,
            allow_http=bool(egress.get("allow_http")), resolver=self._resolver)
        scheme = urlsplit(url).scheme
        client = self._client(host, ip, port, scheme)
        # Connect to the checked address, not to whatever the name resolves to now.
        target, extensions = pin_address(url, host, ip, port)
        headers = {**headers, "Host": host if port in (80, 443) else f"{host}:{port}"}
        limit = self._settings.tool_http_max_response_bytes
        kwargs: dict[str, Any] = {"headers": headers, "extensions": extensions}
        if params is not None:
            kwargs["params"] = params
        if json_body is not None:
            kwargs["json"] = json_body
        try:
            with client.stream(method, target, **kwargs) as resp:
                if 300 <= resp.status_code < 400:
                    raise EgressDenied(
                        f"redirect to {resp.headers.get('location')!r} refused (not followed)")
                body = b""
                for chunk in resp.iter_bytes():
                    body += chunk
                    if len(body) > limit:
                        raise EgressDenied(f"response exceeds {limit} bytes")
                return resp.status_code, resp.headers, body, host, ip
        finally:
            client.close()

    def invoke(self, tool: dict[str, Any], args: dict[str, Any], *,
               credential: dict | None = None) -> dict[str, Any]:
        meta = tool.get("metadata") or {}
        spec = meta.get("http") or {}
        method = (spec.get("method") or "POST").upper()
        headers = {"Accept": "application/json", **(spec.get("headers") or {})}
        headers.update(auth_header(spec, credential))
        status, resp_headers, body, host, ip = self.send(
            method, spec.get("url") or "", meta.get("egress") or {}, headers=headers,
            params=args if method == "GET" else None,
            json_body=None if method == "GET" else args)
        ctype = resp_headers.get("content-type", "")
        if "json" in ctype:
            try:
                payload: Any = json.loads(body or b"null")
            except ValueError:
                payload = body.decode("utf-8", "replace")
        else:
            payload = body.decode("utf-8", "replace")
        if status >= 400:
            raise RuntimeError(f"tool endpoint returned HTTP {status}")
        return {"ok": True, "status": status, "egress": {"host": host, "ip": ip}, "body": payload}


def auth_header(spec: dict, credential: dict | None) -> dict:
    """The brokered credential as a request header (never part of the arguments)."""
    secret = (credential or {}).get("_credential")
    if not secret:
        return {}
    header = spec.get("auth_header") or "Authorization"
    scheme = spec.get("auth_scheme", "Bearer")
    return {header: f"{scheme} {secret}".strip()}


MCP_PROTOCOL_VERSION = "2025-06-18"


def mcp_definition_digest(definition: dict) -> str:
    """What a remote MCP tool claims to be: name, description and input schema."""
    import hashlib

    material = {k: definition.get(k) for k in ("name", "description", "inputSchema")}
    return hashlib.sha256(json.dumps(material, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode()).hexdigest()


class McpToolExecutor(ToolExecutor):
    """Calls one tool on a remote Model Context Protocol server (Streamable
    HTTP transport) through the same egress controls as an HTTP tool.

    ``metadata.mcp``: ``url``, ``tool`` (the remote tool's name) and optionally
    ``definition_sha256``. When the digest is set, the server's current
    definition of the tool is fetched before every call and must match: a
    server that changes a tool's description or schema after it was reviewed
    (a "rug pull") is refused. The digest is part of the sealed registry
    record, so it cannot be edited in the database either.

    Only ``tools/call`` is spoken. Server-initiated requests (sampling,
    elicitation, roots) are not answered, and nothing the server returns is
    executed: the result is data handed back to the governed caller.
    """

    def __init__(self, http: HttpToolExecutor):
        self._http = http

    @staticmethod
    def _messages(headers, body: bytes) -> list[dict]:
        """JSON-RPC messages from a JSON or text/event-stream response body."""
        if "text/event-stream" in headers.get("content-type", ""):
            out = []
            for event in body.decode("utf-8", "replace").replace("\r\n", "\n").split("\n\n"):
                data = "\n".join(line[5:].lstrip(" ") for line in event.split("\n")
                                 if line.startswith("data:"))
                if data:
                    try:
                        out.append(json.loads(data))
                    except ValueError:
                        continue
            return out
        if not body.strip():
            return []
        parsed = json.loads(body)
        return parsed if isinstance(parsed, list) else [parsed]

    def _rpc(self, spec: dict, egress: dict, headers: dict, method: str, params: dict | None,
             request_id: int | None) -> tuple[dict | None, Any]:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        if request_id is not None:
            message["id"] = request_id
        status, resp_headers, body, _, _ = self._http.send(
            "POST", spec.get("url") or "", egress, headers=headers, json_body=message)
        if status >= 400:
            raise RuntimeError(f"MCP server returned HTTP {status} for {method}")
        if request_id is None:
            return None, resp_headers
        try:
            messages = self._messages(resp_headers, body)
        except ValueError as exc:
            raise RuntimeError(f"MCP server sent an unreadable reply to {method}") from exc
        for reply in messages:
            if isinstance(reply, dict) and reply.get("id") == request_id \
                    and ("result" in reply or "error" in reply):
                if "error" in reply:
                    err = reply["error"] or {}
                    raise RuntimeError(f"MCP {method} failed: {str(err.get('message'))[:200]}")
                return reply["result"] or {}, resp_headers
        raise RuntimeError(f"MCP server did not answer {method}")

    def invoke(self, tool: dict[str, Any], args: dict[str, Any], *,
               credential: dict | None = None) -> dict[str, Any]:
        meta = tool.get("metadata") or {}
        spec = meta.get("mcp") or {}
        egress = meta.get("egress") or {}
        name = spec.get("tool") or ""
        if not name:
            raise EgressDenied("MCP tool declares no remote tool name")
        headers = {"Accept": "application/json, text/event-stream",
                   "Content-Type": "application/json", **auth_header(spec, credential)}
        init, resp_headers = self._rpc(spec, egress, headers, "initialize", {
            "protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {},
            "clientInfo": {"name": "agent-control-plane", "version": "1"}}, 1)
        session = resp_headers.get("mcp-session-id")
        if session:
            headers["Mcp-Session-Id"] = session
        headers["MCP-Protocol-Version"] = str(init.get("protocolVersion") or MCP_PROTOCOL_VERSION)
        try:
            self._rpc(spec, egress, headers, "notifications/initialized", None, None)
            pinned = spec.get("definition_sha256")
            if pinned:
                definition, cursor = None, None
                for _ in range(20):  # bounded pagination
                    page, _h = self._rpc(spec, egress, headers, "tools/list",
                                         {"cursor": cursor} if cursor else {}, 2)
                    definition = next((t for t in page.get("tools") or []
                                       if isinstance(t, dict) and t.get("name") == name), None)
                    cursor = page.get("nextCursor")
                    if definition is not None or not cursor:
                        break
                if definition is None:
                    raise EgressDenied(f"MCP server no longer offers tool {name!r}")
                if mcp_definition_digest(definition) != pinned:
                    raise EgressDenied(
                        f"MCP tool {name!r} changed since it was reviewed "
                        "(definition digest mismatch); re-review and re-register it")
            result, _h = self._rpc(spec, egress, headers, "tools/call",
                                   {"name": name, "arguments": args}, 3)
        finally:
            if session:
                with contextlib.suppress(Exception):
                    self._http.send("DELETE", spec.get("url") or "", egress, headers=headers)
        if result.get("isError"):
            text = " ".join(str(c.get("text", "")) for c in result.get("content") or []
                            if isinstance(c, dict))
            raise RuntimeError(f"MCP tool reported an error: {text[:300]}")
        return {"ok": True, "content": result.get("content") or [],
                "structured": result.get("structuredContent")}


_RUNNER = r"""
import importlib, json, resource, sys
req = json.load(sys.stdin)
# Limits are applied here, in the child, before any tool code is imported.
# (A preexec_fn in the parent can deadlock a multi-threaded server.)
lim = req["limits"]
resource.setrlimit(resource.RLIMIT_CPU, (lim["cpu"], lim["cpu"]))
resource.setrlimit(resource.RLIMIT_AS, (lim["mem"], lim["mem"]))
resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024,) * 2)
resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
sys.path[:0] = req["path"]
module, _, name = req["entrypoint"].partition(":")
fn = getattr(importlib.import_module(module), name)
out = fn(req["args"], req.get("credential"))
sys.stdout.write("\n__ACP_RESULT__" + json.dumps(out, default=str))
"""

def network_isolation_available() -> bool:
    """Whether an unprivileged network namespace can be created here."""
    unshare = shutil.which("unshare")
    if not unshare:
        return False
    try:
        return subprocess.run([unshare, "--user", "--net", "true"], capture_output=True,
                              timeout=5).returncode == 0
    except Exception:
        return False


class SandboxedToolExecutor(ToolExecutor):
    def __init__(self, settings):
        self._settings = settings
        self._allowed = tuple(m.strip() for m in settings.tool_sandbox_allowed_modules.split(",")
                              if m.strip())
        self._netns = network_isolation_available()
        if not self._netns:
            log.warning("tool sandbox: network namespaces unavailable; sandboxed tools that "
                        "require network isolation will be refused")

    def invoke(self, tool: dict[str, Any], args: dict[str, Any], *,
               credential: dict | None = None) -> dict[str, Any]:
        spec = (tool.get("metadata") or {}).get("sandbox") or {}
        entrypoint = spec.get("entrypoint") or ""
        module = entrypoint.partition(":")[0]
        if ":" not in entrypoint or not any(
                module == m or module.startswith(m + ".") for m in self._allowed):
            raise PermissionError(
                f"sandbox entry point {entrypoint!r} is not within ACP_TOOL_SANDBOX_ALLOWED_MODULES")
        want_network = bool(spec.get("network"))
        cmd = [sys.executable, "-I", "-c", _RUNNER]
        if not want_network:
            if not self._netns:
                raise PermissionError("network isolation is required for this tool but "
                                      "unavailable on this host; refusing to run it")
            cmd = [shutil.which("unshare"), "--user", "--net", *cmd]
        s = self._settings
        cpu = int(spec.get("cpu_seconds") or s.tool_sandbox_cpu_seconds)
        mem = int(spec.get("memory_mb") or s.tool_sandbox_memory_mb) * 1024 * 1024
        timeout = float(spec.get("timeout_seconds") or s.tool_sandbox_timeout_seconds)

        workdir = tempfile.mkdtemp(prefix="acp-tool-")
        # The child inherits nothing: no service secrets, keys or database URL.
        env = {"PATH": "/usr/bin:/bin", "HOME": workdir, "TMPDIR": workdir,
               "PYTHONDONTWRITEBYTECODE": "1"}
        request = json.dumps({"entrypoint": entrypoint, "args": args, "credential": credential,
                              "path": [p for p in sys.path if p],
                              "limits": {"cpu": cpu, "mem": mem}})
        # Its own session, so a timeout kills the tool and anything it started.
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, cwd=workdir, env=env,
                                start_new_session=True)
        try:
            stdout, stderr = proc.communicate(request.encode(), timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            raise RuntimeError(f"sandboxed tool exceeded {timeout:.0f}s and was killed") from exc
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        if proc.returncode != 0:
            tail = stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
            raise RuntimeError(f"sandboxed tool failed (exit {proc.returncode}): {tail[0][:300]}")
        marker = b"\n__ACP_RESULT__"
        idx = stdout.rfind(marker)
        if idx < 0:
            raise RuntimeError("sandboxed tool produced no result")
        out = json.loads(stdout[idx + len(marker):])
        return out if isinstance(out, dict) else {"ok": True, "result": out}


class DispatchingToolExecutor(ToolExecutor):
    def __init__(self, settings, local: LocalFunctionToolExecutor | None = None):
        self.local = local or LocalFunctionToolExecutor()
        self.http = HttpToolExecutor(settings)
        self.mcp = McpToolExecutor(self.http)
        self._settings = settings
        self._sandbox: SandboxedToolExecutor | None = None

    # The in-process registry stays reachable for callers that register built-ins.
    def register(self, tool_id, fn):
        self.local.register(tool_id, fn)

    def register_by_name(self, tool_name, fn):
        self.local.register_by_name(tool_name, fn)

    def runtime_for(self, tool: dict[str, Any]) -> str:
        meta = tool.get("metadata") or {}
        return ("http" if meta.get("http") else "mcp" if meta.get("mcp")
                else "sandbox" if meta.get("sandbox") else "local")

    def invoke(self, tool: dict[str, Any], args: dict[str, Any], *,
               credential: dict | None = None) -> dict[str, Any]:
        runtime = self.runtime_for(tool)
        if runtime == "http":
            return self.http.invoke(tool, args, credential=credential)
        if runtime == "mcp":
            return self.mcp.invoke(tool, args, credential=credential)
        if runtime == "sandbox":
            if self._sandbox is None:
                self._sandbox = SandboxedToolExecutor(self._settings)
            return self._sandbox.invoke(tool, args, credential=credential)
        return self.local.invoke(tool, args, credential=credential)
