from __future__ import annotations

import json
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlsplit


def parse_query_params(url: str) -> dict[str, list[str]]:
    query = urlsplit(url).query
    return parse_qs(query, keep_blank_values=True)


def parse_form_body(body: str) -> dict[str, list[str]]:
    return parse_qs(body, keep_blank_values=True)


def parse_json_body(body: str) -> dict:
    if not body.strip():
        return {}
    parsed = json.loads(body)
    if not isinstance(parsed, dict):
        raise ValueError("JSON body must be an object.")
    return parsed


def parse_headers_text(text: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if ":" not in line:
            raise ValueError(f"Invalid header line: {raw_line}")
        name, value = line.split(":", 1)
        header_name = name.strip()
        if not header_name:
            raise ValueError(f"Invalid header line: {raw_line}")
        headers[header_name] = value.strip()
    return headers


def parse_cookie_text(text: str) -> dict[str, str]:
    raw = text.strip()
    if not raw:
        return {}

    if raw.lower().startswith("cookie:"):
        raw = raw.split(":", 1)[1].strip()

    cookie = SimpleCookie()
    cookie.load(raw.replace("\n", "; "))
    parsed = {key: morsel.value for key, morsel in cookie.items()}
    if parsed:
        return parsed

    fallback: dict[str, str] = {}
    for chunk in raw.replace("\n", ";").split(";"):
        item = chunk.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"Invalid cookie entry: {item}")
        name, value = item.split("=", 1)
        fallback[name.strip()] = value.strip()
    return fallback
