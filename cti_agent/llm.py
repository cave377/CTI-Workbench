"""Cliente mínimo da Messages API da Anthropic (somente biblioteca padrão), com streaming e retentativas."""
import json
import random
import time
import urllib.error
import urllib.request
from typing import Callable, Optional

from . import config

RETRYABLE_HTTP = {408, 409, 429, 500, 502, 503, 504, 529}
RETRYABLE_STREAM_ERRORS = {"overloaded_error", "api_error", "rate_limit_error"}


class APIError(Exception):
    def __init__(self, message: str, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


def _open(payload: dict, timeout: int, api_key: str = "", base_url: str = ""):
    req = urllib.request.Request(
        (base_url or config.ANTHROPIC_BASE_URL).rstrip("/") + "/v1/messages",
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "x-api-key": api_key or config.ANTHROPIC_API_KEY,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
            "accept": "text/event-stream",
        },
    )
    return urllib.request.urlopen(req, timeout=timeout)


def _consume_stream(resp, on_block: Optional[Callable[[dict], None]]) -> dict:
    """Reconstrói a mensagem final a partir dos eventos SSE da API."""
    message: dict = {}
    blocks: dict = {}
    partial_json: dict = {}
    for raw in resp:
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if not data:
            continue
        ev = json.loads(data)
        etype = ev.get("type")
        if etype == "message_start":
            message = ev["message"]
            message["content"] = []
        elif etype == "content_block_start":
            idx = ev["index"]
            block = ev["content_block"]
            blocks[idx] = block
            if block.get("type") in ("tool_use", "server_tool_use"):
                partial_json[idx] = ""
        elif etype == "content_block_delta":
            idx, delta = ev["index"], ev["delta"]
            block = blocks[idx]
            dtype = delta.get("type")
            if dtype == "text_delta":
                block["text"] = block.get("text", "") + delta["text"]
            elif dtype == "input_json_delta":
                partial_json[idx] = partial_json.get(idx, "") + delta.get("partial_json", "")
            elif dtype == "citations_delta":
                if not block.get("citations"):
                    block["citations"] = []
                block["citations"].append(delta["citation"])
            elif dtype == "thinking_delta":
                block["thinking"] = block.get("thinking", "") + delta.get("thinking", "")
            elif dtype == "signature_delta":
                block["signature"] = delta.get("signature", "")
        elif etype == "content_block_stop":
            idx = ev["index"]
            block = blocks.get(idx, {})
            if idx in partial_json:
                txt = partial_json.pop(idx)
                try:
                    block["input"] = json.loads(txt) if txt else {}
                except json.JSONDecodeError:
                    block["input"] = {"_raw": txt}
            if block.get("type") == "text" and not block.get("citations"):
                block.pop("citations", None)
            if on_block:
                on_block(block)
        elif etype == "message_delta":
            message.update({k: v for k, v in ev.get("delta", {}).items() if v is not None})
            usage = ev.get("usage") or {}
            message.setdefault("usage", {}).update({k: v for k, v in usage.items() if v is not None})
        elif etype == "error":
            err = ev.get("error", {})
            raise APIError(f"{err.get('type')}: {err.get('message')}", err.get("type") in RETRYABLE_STREAM_ERRORS)
    message["content"] = [blocks[i] for i in sorted(blocks)]
    if not message.get("stop_reason"):
        raise APIError("Stream encerrado antes do fim da mensagem", retryable=True)
    return message


def create_message(payload: dict, on_block: Optional[Callable[[dict], None]] = None,
                   on_retry: Optional[Callable[[str], None]] = None,
                   timeout: int = 600, max_retries: int = 6, api_key: str = "", base_url: str = "") -> dict:
    """Envia uma requisição à Messages API (streaming) e devolve a mensagem completa."""
    if not (api_key or config.ANTHROPIC_API_KEY):
        raise APIError("Chave da API não configurada (abra Configurações no site).")
    payload = {**payload, "stream": True}
    last_err = ""
    for attempt in range(max_retries + 1):
        wait = min(60.0, 2 ** attempt) + random.random()
        try:
            with _open(payload, timeout, api_key, base_url) as resp:
                return _consume_stream(resp, on_block)
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            last_err = f"HTTP {e.code}: {body[:600]}"
            if e.code == 429:
                last_err = "Limite de taxa da API atingido (429 — tokens ou requisições por minuto da conta)"
            elif e.code == 529:
                last_err = "API da Anthropic sobrecarregada (529)"
            if e.code not in RETRYABLE_HTTP:
                raise APIError(last_err)
            ra = e.headers.get("retry-after") if e.headers else None
            if ra:
                try:
                    wait = max(wait, float(ra))
                except ValueError:
                    pass
        except APIError as e:
            last_err = str(e)
            if not e.retryable:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
            last_err = f"Erro de rede: {e}"
        if attempt < max_retries:
            if on_retry:
                on_retry(f"{last_err[:160]} — nova tentativa em {wait:.0f}s")
            time.sleep(wait)
    raise APIError(f"Falha após {max_retries + 1} tentativas: {last_err}")


def add_usage(total: dict, usage: Optional[dict]) -> None:
    if not usage:
        return
    for key in ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"):
        total[key] = total.get(key, 0) + (usage.get(key) or 0)
    stu = usage.get("server_tool_use") or {}
    for key in ("web_search_requests", "web_fetch_requests"):
        total[key] = total.get(key, 0) + (stu.get(key) or 0)
