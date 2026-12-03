"""Tool runtimes with enforced boundaries.

``HttpToolExecutor``
    Calls an HTTP API on the tool's behalf. Egress is deny-by-default: the
    target host must be on the tool's own allowlist (part of its sealed
    definition) and, if one is configured, on the deployment-wide allowlist.
    Private, loopback, link-local and cloud-metadata addresses are refused,
    and redirects are not followed. The brokered credential is attached here,
    server-side. (The host is resolved once for the check and again by the
    HTTP client; a network egress policy is still the backstop against DNS
    rebinding.)

``SandboxedToolExecutor``
    Runs a Python entry point in a separate process with CPU, memory, file
    and process limits, an empty environment, a throwaway working directory
    and, where the kernel allows it, no network. This is process-level
    containment for semi-trusted code. It is not a microVM: for hostile code
    run the worker under gVisor/Kata (see the Helm chart's ``runtimeClassName``).

``DispatchingToolExecutor``
    Chooses by the tool's metadata: ``http`` -> HTTP, ``sandbox`` -> sandbox,
    otherwise the in-process registry of built-in functions.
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

    def invoke(self, tool: dict[str, Any], args: dict[str, Any], *,
               credential: dict | None = None) -> dict[str, Any]:
        meta = tool.get("metadata") or {}
        spec = meta.get("http") or {}
        egress = meta.get("egress") or {}
        url = spec.get("url") or ""
        method = (spec.get("method") or "POST").upper()
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            raise EgressDenied(f"unsupported HTTP method {method!r}")
        host, ip, port = check_egress(
            url, list(egress.get("allowed_hosts") or []), self._global,
            allow_private=self._settings.tool_egress_allow_private,
            allow_http=bool(egress.get("allow_http")), resolver=self._resolver)
        headers = {"Accept": "application/json", **(spec.get("headers") or {})}
        secret = (credential or {}).get("_credential")
        if secret:
            header = spec.get("auth_header") or "Authorization"
            scheme = spec.get("auth_scheme", "Bearer")
            headers[header] = f"{scheme} {secret}".strip()
        scheme = urlsplit(url).scheme
        client = self._client(host, ip, port, scheme)
        limit = self._settings.tool_http_max_response_bytes
        kwargs: dict[str, Any] = {"headers": headers}
        if method == "GET":
            kwargs["params"] = args
        else:
            kwargs["json"] = args
        try:
            with client.stream(method, url, **kwargs) as resp:
                if 300 <= resp.status_code < 400:
                    raise EgressDenied(
                        f"redirect to {resp.headers.get('location')!r} refused (not followed)")
                body = b""
                for chunk in resp.iter_bytes():
                    body += chunk
                    if len(body) > limit:
                        raise EgressDenied(f"response exceeds {limit} bytes")
                status = resp.status_code
                ctype = resp.headers.get("content-type", "")
        finally:
            client.close()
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
        self._settings = settings
        self._sandbox: SandboxedToolExecutor | None = None

    # The in-process registry stays reachable for callers that register built-ins.
    def register(self, tool_id, fn):
        self.local.register(tool_id, fn)

    def register_by_name(self, tool_name, fn):
        self.local.register_by_name(tool_name, fn)

    def runtime_for(self, tool: dict[str, Any]) -> str:
        meta = tool.get("metadata") or {}
        return "http" if meta.get("http") else "sandbox" if meta.get("sandbox") else "local"

    def invoke(self, tool: dict[str, Any], args: dict[str, Any], *,
               credential: dict | None = None) -> dict[str, Any]:
        runtime = self.runtime_for(tool)
        if runtime == "http":
            return self.http.invoke(tool, args, credential=credential)
        if runtime == "sandbox":
            if self._sandbox is None:
                self._sandbox = SandboxedToolExecutor(self._settings)
            return self._sandbox.invoke(tool, args, credential=credential)
        return self.local.invoke(tool, args, credential=credential)
