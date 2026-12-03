"""Entry points run inside the tool sandbox by tests/security/test_tool_runtime.py."""

import os
import socket


def echo(args, credential):
    return {"ok": True, "echo": args, "saw_credential": bool((credential or {}).get("_credential"))}


def environment(args, credential):
    return {"env": sorted(os.environ), "cwd": os.getcwd()}


def burn_cpu(args, credential):
    while True:
        pass


def eat_memory(args, credential):
    blob = bytearray(2 * 1024 * 1024 * 1024)
    return {"len": len(blob)}


def phone_home(args, credential):
    s = socket.create_connection(("1.1.1.1", 443), timeout=3)
    s.close()
    return {"connected": True}


def crash(args, credential):
    raise RuntimeError("boom")
