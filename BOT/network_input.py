from __future__ import annotations

import asyncio
import copy
import json
import re
import secrets
from urllib.parse import quote
from typing import Iterable

from .socks5 import Socks5Config, Socks5Error, normalize_host


EDIT_TTL = 600.0
XRAY_FIELDS = frozenset({"xr_socks5_host", "xr_socks5_port", "xr_socks5_username", "xr_socks5_pass"})
FREETURN_FIELDS = frozenset({"ft_socks5_host", "ft_socks5_port", "ft_socks5_username", "ft_socks5_pass"})


async def finish_transaction(coro):
    task = asyncio.create_task(coro)
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue
            except Exception:
                break
        if not task.cancelled():
            task.exception()
        raise


def new_edit_id() -> str:
    return secrets.token_hex(4)


def settings_input(config: Socks5Config, ident: str, value: str) -> Socks5Config:
    if ident not in XRAY_FIELDS | FREETURN_FIELDS:
        raise Socks5Error("host")
    draft = copy.deepcopy(config)
    text = str(value or "")
    if ident.endswith("_socks5_host"):
        draft.host = normalize_host(text.strip())
    elif ident.endswith("_socks5_port"):
        port = text.strip()
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            raise Socks5Error("port")
        draft.port = int(port)
    elif ident.endswith(("_socks5_username", "_socks5_pass")):
        if not text or len(text.encode("utf-8")) > 255 or any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
            raise Socks5Error("auth")
        if ident.endswith("_socks5_username"):
            draft.username = text
        else:
            draft.password = text
    else:
        raise Socks5Error("host")
    draft.udp_supported = None
    draft.enabled = True
    return draft


def safe_host(value: str) -> str:
    try:
        return normalize_host(value)
    except (Socks5Error, ValueError, TypeError):
        return ""


def redact_proxy_secrets(text: str, configs: Iterable[Socks5Config]) -> str:
    output = str(text or "")
    variants: set[str] = set()
    for config in configs:
        for secret in (config.username, config.password):
            if not secret:
                continue
            variants.update((secret, json.dumps(secret, ensure_ascii=True)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1], quote(secret, safe="")))
    for secret in sorted(variants, key=len, reverse=True):
        output = output.replace(secret, "[redacted]")
    return output
