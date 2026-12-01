"""Camada de provedores de modelos: Anthropic (Claude), OpenAI e Google Gemini.

Cada provedor oferece três operações, com a mesma interface:
  research()   – pesquisa web com a busca nativa do provedor; devolve o dossiê com marcadores [S#]
  structured() – gera um objeto JSON (o relatório) a partir de um prompt e de um esquema
  chat()       – conversa (perguntas ao agente, relatórios redigidos), com ou sem busca web

As fontes encontradas por qualquer provedor vão para o mesmo registro central (S1, S2…).
"""
import json
import random
import re
import threading
import time
from collections import deque
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Optional
from urllib.parse import urlsplit

from . import config, llm, ratelimit

PROVIDERS = {"anthropic": "Anthropic (Claude)", "openai": "OpenAI", "gemini": "Google Gemini", "deepseek": "DeepSeek"}
MODEL_SUGGESTIONS = {
    "anthropic": ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2"],
    "openai": ["gpt-6.2-astra", "gpt-5.5", "gpt-5.4"],
    "gemini": ["gemini-3.8-flash", "gemini-3.6-flash", "gemini-3.1-pro-preview", "gemini-3.5-flash-lite"],
    "deepseek": ["deepseek-flash", "deepseek-v4-pro"],
}
RETRYABLE = {408, 409, 429, 500, 502, 503, 504, 529}
Emit = Callable[..., None]


def guess_provider(model: str) -> str:
    m = (model or "").lower()
    if m.startswith("claude"):
        return "anthropic"
    if m.startswith("gemini") or m.startswith("models/gemini"):
        return "gemini"
    if m.startswith("deepseek"):
        return "deepseek"
    if m.startswith(("gpt", "o1", "o3", "o4", "chatgpt", "codex")):
        return "openai"
    return ""


def _noop(*_a, **_k):
    pass




_CTX_ERR = re.compile(r"prompt is too long|context.?length|context window|maximum context|too many (input )?tokens|"
                      r"exceeds? the (maximum|context|token)|input token count|request too large|request_too_large", re.I)


def is_context_error(e: Exception) -> bool:
    """Erro de entrada maior que a janela de contexto do modelo."""
    return bool(_CTX_ERR.search(str(e)))


def est_tokens(obj) -> int:
    """Estimativa conservadora (português/JSON ≈ 3 caracteres por token). Aceita texto ou estrutura JSON."""
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    return len(text or "") // 3 + 1


def friendly(code: int, body: str) -> str:
    if code == 429:
        return "Limite de taxa da API atingido (429 — tokens ou requisições por minuto)"
    if code in (529, 503):
        return f"API sobrecarregada ({code})"
    if code == 413:
        return "Requisição grande demais (413)"
    return f"HTTP {code}: {body[:300]}"


# ------------------------------------------------------------------ HTTP genérico
def http_json(url: str, payload: Optional[dict], headers: dict, timeout: int = 600, retries: int = 5,
              on_retry: Optional[Callable[[str], None]] = None, method: str = "POST") -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    last = ""
    for attempt in range(retries + 1):
        wait = min(60.0, 2 ** attempt) + random.random()
        req = urllib.request.Request(url, data=data, method=method, headers={"content-type": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            last = f"HTTP {e.code}: {body[:600]}"
            if e.code not in RETRYABLE:
                raise llm.APIError(last)
            ra = e.headers.get("retry-after") if e.headers else None
            if ra:
                try:
                    wait = max(wait, float(ra))
                except ValueError:
                    pass
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
            last = f"Erro de rede: {e}"
        if attempt < retries:
            if on_retry:
                code = int(last[5:8]) if last.startswith("HTTP ") and last[5:8].isdigit() else 0
                on_retry(f"{friendly(code, last) if code else last[:160]} — nova tentativa em {wait:.0f}s")
            time.sleep(wait)
    raise llm.APIError(f"Falha após {retries + 1} tentativas: {last}")


def extract_json(text: str):
    text = (text or "").strip()
    if "```" in text:
        chunks = text.split("```")
        text = max(chunks, key=len).removeprefix("json").strip()
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        return json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return None


def _insert_markers(text: str, inserts: list) -> str:
    """inserts: lista de (posição_em_caracteres, [ids]). Insere ' [S1, S2]' nas posições, de trás para frente."""
    merged: dict = {}
    for pos, ids in inserts:
        pos = max(0, min(len(text), pos))
        lst = merged.setdefault(pos, [])
        for i in ids:
            if i and i not in lst:
                lst.append(i)
    for pos in sorted(merged, reverse=True):
        if merged[pos]:
            text = text[:pos] + f" [{', '.join(merged[pos])}]" + text[pos:]
    return text


# =============================================================== Anthropic
def _anthropic_absorb(content: list, registry, angle: str = "", docs: Optional[list] = None) -> str:
    parts = []
    for b in content:
        t = b.get("type")
        if t == "web_search_tool_result":
            res = b.get("content")
            if isinstance(res, list):
                for r in res:
                    if r.get("type") == "web_search_result":
                        registry.add(r.get("url", ""), r.get("title", ""), r.get("page_age", ""), "search", angle)
        elif t == "web_fetch_tool_result":
            res = b.get("content") or {}
            if res.get("type") == "web_fetch_result":
                doc = res.get("content") or {}
                sid = registry.add(res.get("url", ""), doc.get("title", ""), "", "fetch", angle)
                data = (doc.get("source") or {}).get("data")
                if docs is not None and sid and isinstance(data, str):
                    docs.append((sid, doc.get("title", ""), res.get("url", ""), data))
        elif t == "text":
            ids = []
            for c in b.get("citations") or []:
                sid = registry.cite(c.get("url", ""), c.get("title") or c.get("document_title") or "")
                if sid and sid not in ids:
                    ids.append(sid)
            parts.append(b.get("text", "") + (f" [{', '.join(ids)}]" if ids else ""))
    return "".join(parts)


def _strip_cache(obj):
    """Cópia sem marcadores cache_control (a DeepSeek faz cache automaticamente)."""
    if isinstance(obj, dict):
        return {k: _strip_cache(v) for k, v in obj.items() if k != "cache_control"}
    if isinstance(obj, list):
        return [_strip_cache(x) for x in obj]
    return obj


def _send(flavor: str, payload: dict, **kw) -> dict:
    """Envia ao endpoint Messages: Anthropic, ou o endpoint compatível da DeepSeek."""
    if flavor == "deepseek":
        key = kw.pop("api_key", "") or config.DEEPSEEK_API_KEY
        if not key:
            raise llm.APIError("Chave da DeepSeek não configurada (Configurações → DEEPSEEK_API_KEY).")
        return llm.create_message(_strip_cache(payload), base_url=config.DEEPSEEK_BASE_URL, api_key=key, **kw)
    return llm.create_message(payload, **kw)


# Na DeepSeek, as ferramentas de servidor (deepseek_web_search / deepseek_read_url) só existem em alguns
# modelos (hoje, deepseek-flash). Outros modelos (ex.: deepseek-v4-pro) recusam com HTTP 400; nesse caso a
# etapa com busca na web passa para o modelo de busca, e o modelo escolhido segue no relatório/estruturação.
DEEPSEEK_SEARCH_MODEL = "deepseek-flash"
_DEEPSEEK_NO_TOOLS: set = set()


def _deepseek_tools_unsupported(err: Exception) -> bool:
    m = str(err).lower()
    return ("server-side tool" in m or "deepseek_web_search" in m) and ("unavailable" in m or "not support" in m)


def _deepseek_web(model: str, run, emit: Emit, angle: str = ""):
    """Executa run(modelo) com busca na web; se o modelo não aceitar as ferramentas de servidor, refaz com o de busca."""
    note = (f"O modelo {model} não tem busca na web na DeepSeek; esta etapa usa {DEEPSEEK_SEARCH_MODEL} "
            f"(o relatório continua com o modelo escolhido).")
    if model != DEEPSEEK_SEARCH_MODEL and model in _DEEPSEEK_NO_TOOLS:
        emit("warn", note, angle=angle)
        return run(DEEPSEEK_SEARCH_MODEL)
    try:
        return run(model)
    except llm.APIError as e:
        if model == DEEPSEEK_SEARCH_MODEL or not _deepseek_tools_unsupported(e):
            raise
        _DEEPSEEK_NO_TOOLS.add(model)
        emit("warn", note, angle=angle)
        return run(DEEPSEEK_SEARCH_MODEL)


def _deepseek_tools() -> list:
    # deep thinking search (pensamento ativado) faz buscas, abre e consulta páginas; não aceita limites nem domínios bloqueados
    return [{"type": "deepseek_web_search", "name": "deepseek_web_search"}]


def _anthropic_tools(searches: int, fetches: int, blocked: list, fetch_tokens: int = 15000) -> list:
    tools = [{"type": config.WEB_SEARCH_TOOL, "name": "web_search", "max_uses": max(1, searches)}]
    if fetches:
        tools.append({"type": config.WEB_FETCH_TOOL, "name": "web_fetch", "max_uses": fetches,
                      "max_content_tokens": int(fetch_tokens), "citations": {"enabled": True}})
    if blocked:
        for t in tools:
            t["blocked_domains"] = blocked
    return tools


def _set_cache_breakpoint(messages: list) -> None:
    """Marca o fim do histórico para cache (leituras de cache custam menos e não contam no limite por minuto)."""
    for m in messages:
        if isinstance(m.get("content"), list):
            for blk in m["content"]:
                if isinstance(blk, dict):
                    blk.pop("cache_control", None)
    last = messages[-1] if messages else None
    if last and last["role"] == "assistant" and isinstance(last["content"], list):
        for blk in reversed(last["content"]):
            if isinstance(blk, dict) and blk.get("type") == "text" and blk.get("text"):
                blk["cache_control"] = {"type": "ephemeral"}
                break


def _anthropic_loop(payload: dict, registry, angle: str, emit: Emit, usage: dict, salvage=None, budget: int = 0,
                    flavor: str = "anthropic") -> str:
    """salvage(texts, docs) é chamado se o contexto estourar: escreve o dossiê com o que já foi coletado."""
    def on_block(b):
        if b.get("type") == "server_tool_use":
            inp = b.get("input") or {}
            name, action = b.get("name"), inp.get("action", "")
            if name == "web_fetch" or action in ("open_page", "read_link"):
                emit("fetch", inp.get("url", ""), angle=angle)
            elif name in ("web_search", "deepseek_web_search") and action in ("", "search"):
                emit("search", inp.get("query") or "; ".join(inp.get("queries") or []), angle=angle)
        elif b.get("type") in ("web_search_tool_result", "web_fetch_tool_result"):
            c = b.get("content")
            if isinstance(c, dict) and c.get("error_code"):
                emit("warn", f"Ferramenta retornou erro: {c['error_code']}", angle=angle)

    messages = payload["messages"]
    texts, docs = [], []
    budget = budget or int(config.research_window() * 0.55)
    for _ in range(15):
        try:
            resp = _send(flavor, payload, on_block=on_block, on_retry=lambda m: emit("warn", m, angle=angle))
        except llm.APIError as e:
            if salvage and is_context_error(e):
                emit("warn", "Limite de contexto do modelo atingido; escrevendo o dossiê com o material já coletado.", angle=angle)
                return salvage(texts, docs)
            raise
        llm.add_usage(usage, resp.get("usage"))
        content = resp.get("content", [])
        texts.append(_anthropic_absorb(content, registry, angle, docs))
        if messages[-1]["role"] == "assistant" and isinstance(messages[-1]["content"], list):
            messages[-1]["content"].extend(content)
        else:
            messages.append({"role": "assistant", "content": content})
        if resp.get("stop_reason") != "pause_turn":
            break
        if salvage and est_tokens(messages) > budget * 0.85:
            emit("warn", f"Contexto perto do orçamento ({est_tokens(messages):,} de {budget:,} tokens); encerrando a frente "
                         "e escrevendo o dossiê com o que já foi coletado.".replace(",", "."), angle=angle)
            return salvage(texts, docs)
        if flavor == "anthropic":
            _set_cache_breakpoint(messages)
    return "\n".join(t for t in texts if t.strip())


def _make_salvage(provider: str, model: str, system: str, prompt: str, registry, angle: str, emit: Emit, usage: dict,
                  budget: int = 0):
    """Plano B: sem ferramentas, escreve o dossiê a partir do texto parcial e das páginas já lidas."""
    budget = budget or int(config.research_window() * 0.55)

    def salvage(texts: list, docs: list) -> str:
        budget_chars = int(budget * 3 * 0.6)
        partial = "\n".join(t for t in texts if t.strip())[: budget_chars // 4]
        per_doc = max(2000, (budget_chars - len(partial)) // max(1, len(docs))) if docs else 0
        pages = "\n\n".join(f"[{sid}] {title} — {url}\n{text[:per_doc]}" for sid, title, url, text in docs)
        others = ""
        items = getattr(registry, "items", [])
        if items:
            others = "\n".join(f"[{x['id']}] {x.get('title', '')} — {x['url']}" for x in items if angle in (x.get("angles") or []))[:20000]
        msg = (prompt + "\n\nATENÇÃO: a pesquisa atingiu o limite de contexto e não pode mais buscar. Escreva AGORA o dossiê "
               "usando somente o material abaixo. Cite as fontes pelos marcadores entre colchetes indicados (ex.: [S3]) ao lado "
               "de cada afirmação e liste em 'Lacunas' o que ficou sem verificar.\n\n## Texto parcial já produzido\n"
               + (partial or "(nenhum)") + "\n\n## Páginas lidas\n" + (pages or "(nenhuma)")
               + "\n\n## Outras fontes encontradas (só título)\n" + (others or "(nenhuma)"))
        if est_tokens(msg) > budget:
            msg = msg[: int(budget * 3 * 0.9)]
        return chat(provider, model, system, [{"role": "user", "content": msg}], use_web=False, max_tokens=8000,
                    emit=emit, usage=usage)
    return salvage


def _anthropic_research(model, system, prompt, limits, registry, angle, emit, usage, flavor="anthropic"):
    budget = limits.get("budget") or 0
    if flavor == "deepseek":
        extra = (f"\n\nFaça cerca de {limits['searches']} buscas com termos variados e abra as páginas mais relevantes "
                 f"(até {limits['fetches']}).")
        if limits.get("blocked"):
            extra += f" Não use como fonte estes domínios: {', '.join(limits['blocked'])}."

        def run(m):
            payload = {"model": m, "max_tokens": 32000, "system": system, "thinking": {"type": "enabled"},
                       "tools": _deepseek_tools(), "messages": [{"role": "user", "content": prompt + extra}]}
            return _anthropic_loop(payload, registry, angle, emit, usage, budget=budget, flavor=flavor,
                                   salvage=_make_salvage(flavor, m, system, prompt, registry, angle, emit, usage, budget))
        return _deepseek_web(model, run, emit, angle)
    else:
        payload = {"model": model, "max_tokens": 16000, "system": system,
                   "tools": _anthropic_tools(limits["searches"], limits["fetches"], limits.get("blocked") or [],
                                             limits.get("fetch_tokens", 15000)),
                   "messages": [{"role": "user", "content": prompt}]}
    budget = limits.get("budget") or 0
    return _anthropic_loop(payload, registry, angle, emit, usage, budget=budget, flavor=flavor,
                           salvage=_make_salvage(flavor, model, system, prompt, registry, angle, emit, usage, budget))


def _anthropic_structured(model, system, prompt, schema, max_tokens, emit, usage, suffix="", flavor="anthropic"):
    tool = {"name": "submit_report", "description": "Envia o relatório CTI estruturado, uma única vez e completo.",
            "input_schema": schema}
    content = [{"type": "text", "text": prompt, "cache_control": {"type": "ephemeral"}},
               {"type": "text", "text": (suffix or "") + "\n\nResponda chamando a ferramenta submit_report."}]
    resp = _send(flavor,
        {"model": model, "max_tokens": max_tokens, "system": system, "tools": [tool], "tool_choice": {"type": "auto"},
         "messages": [{"role": "user", "content": content}]},
        on_retry=lambda m: emit("warn", m), timeout=900)
    llm.add_usage(usage, resp.get("usage"))
    block = next((b for b in resp.get("content", []) if b.get("type") == "tool_use"), None)
    obj = block.get("input") if block else None
    if not obj or "_raw" in obj:
        obj = extract_json("".join(b.get("text", "") for b in resp.get("content", []) if b.get("type") == "text"))
    return obj, resp.get("stop_reason") == "max_tokens"


def _anthropic_chat(model, system, messages, use_web, registry, angle, max_tokens, emit, usage, flavor="anthropic"):
    msgs = [dict(m) for m in messages]
    if msgs and isinstance(msgs[0]["content"], str) and len(msgs[0]["content"]) > 6000:
        msgs[0]["content"] = [{"type": "text", "text": msgs[0]["content"], "cache_control": {"type": "ephemeral"}}]
    payload = {"model": model, "max_tokens": max_tokens, "system": system, "messages": msgs}
    if use_web and flavor == "deepseek":
        def run(m):
            return _anthropic_loop(dict(payload, model=m, tools=_deepseek_tools()), registry, angle, emit, usage, flavor=flavor)
        return _deepseek_web(model, run, emit, angle)
    if use_web:
        payload["tools"] = _anthropic_tools(5, 3, config.BLOCKED_DOMAINS)
    return _anthropic_loop(payload, registry, angle, emit, usage, flavor=flavor)


# ================================================================== OpenAI
def _openai_headers(api_key: str = "") -> dict:
    return {"authorization": f"Bearer {api_key or config.OPENAI_API_KEY}"}


def _openai_create(body: dict, emit: Emit, api_key: str = "", timeout: int = 900) -> dict:
    """Cria uma resposta em modo background (resiste a pesquisas longas) e acompanha até terminar."""
    if not (api_key or config.OPENAI_API_KEY):
        raise llm.APIError("Chave da OpenAI não configurada (Configurações → OPENAI_API_KEY).")
    base = config.OPENAI_BASE_URL
    body = {**body, "background": True, "store": True}
    if config.OPENAI_REASONING and "reasoning" not in body:
        body["reasoning"] = {"effort": config.OPENAI_REASONING}
    r = http_json(f"{base}/responses", body, _openai_headers(api_key), timeout=120, on_retry=lambda m: emit("warn", m))
    t0 = time.time()
    while r.get("status") in ("queued", "in_progress"):
        if time.time() - t0 > timeout:
            raise llm.APIError("Tempo esgotado aguardando a resposta da OpenAI.")
        time.sleep(3)
        r = http_json(f"{base}/responses/{r['id']}", None, _openai_headers(api_key), timeout=60, method="GET",
                      on_retry=lambda m: emit("warn", m))
    if r.get("status") == "failed":
        err = r.get("error") or {}
        raise llm.APIError(f"OpenAI: {err.get('code', '')} {err.get('message', 'falha')}")
    return r


def _openai_usage(usage: dict, r: dict) -> None:
    u = r.get("usage") or {}
    usage["input_tokens"] = usage.get("input_tokens", 0) + (u.get("input_tokens") or 0)
    usage["output_tokens"] = usage.get("output_tokens", 0) + (u.get("output_tokens") or 0)
    cached = (u.get("input_tokens_details") or {}).get("cached_tokens") or 0
    usage["cache_read_input_tokens"] = usage.get("cache_read_input_tokens", 0) + cached


def _openai_absorb(r: dict, registry, angle: str, emit: Emit, usage: dict) -> str:
    texts = []
    searches = 0
    for item in r.get("output") or []:
        t = item.get("type")
        if t == "web_search_call":
            act = item.get("action") or {}
            if act.get("type") == "search":
                searches += 1
                q = act.get("query") or "; ".join(act.get("queries") or [])
                emit("search", q, angle=angle)
                for s in act.get("sources") or []:
                    if s.get("url"):
                        registry.add(s["url"], s.get("title", ""), "", "search", angle)
            elif act.get("type") in ("open_page", "find_in_page") and act.get("url"):
                emit("fetch", act["url"], angle=angle)
                registry.add(act["url"], "", "", "fetch", angle)
        elif t == "message":
            for c in item.get("content") or []:
                if c.get("type") != "output_text":
                    continue
                text = c.get("text", "")
                inserts = []
                for a in c.get("annotations") or []:
                    if a.get("type") == "url_citation" and a.get("url"):
                        registry.add(a["url"], a.get("title", ""), "", "search", angle)
                        sid = registry.cite(a["url"], a.get("title", ""))
                        inserts.append((a.get("end_index", len(text)), [sid]))
                texts.append(_insert_markers(text, inserts))
    usage["web_search_requests"] = usage.get("web_search_requests", 0) + searches
    _openai_usage(usage, r)
    if r.get("status") == "incomplete":
        emit("warn", f"Resposta da OpenAI incompleta: {(r.get('incomplete_details') or {}).get('reason', '')}", angle=angle)
    return "\n".join(texts)


def _openai_search_tool(blocked: list) -> dict:
    tool = {"type": "web_search"}
    if blocked:
        tool["filters"] = {"blocked_domains": blocked[:100]}
    return tool


def _openai_research(model, system, prompt, limits, registry, angle, emit, usage):
    tool = _openai_search_tool(limits.get("blocked") or [])
    tool["search_context_size"] = "low" if limits.get("fetch_tokens", 15000) < 8000 else "medium"
    body = {"model": model, "instructions": system, "input": prompt, "tools": [tool],
            "max_tool_calls": limits["searches"] + limits["fetches"],
            "include": ["web_search_call.action.sources"], "max_output_tokens": 32000}
    return _openai_absorb(_openai_create(body, emit), registry, angle, emit, usage)


def _openai_structured(model, system, prompt, schema, max_tokens, emit, usage, suffix=""):
    prompt = prompt + (suffix or "")
    body = {"model": model, "instructions": system, "input": prompt, "max_output_tokens": max_tokens + 16000,
            "text": {"format": {"type": "json_schema", "name": "relatorio_cti", "schema": schema, "strict": False}}}
    try:
        r = _openai_create(body, emit)
    except llm.APIError as e:
        if "HTTP 400" not in str(e):
            raise
        emit("warn", "O modelo recusou o esquema JSON; usando modo JSON simples.")
        body["text"] = {"format": {"type": "json_object"}}
        body["input"] = prompt + "\n\nResponda somente com o objeto JSON do relatório, seguindo o esquema:\n" + json.dumps(schema)
        r = _openai_create(body, emit)
    _openai_usage(usage, r)
    text = "".join(c.get("text", "") for item in r.get("output") or [] if item.get("type") == "message"
                   for c in item.get("content") or [] if c.get("type") == "output_text")
    truncated = r.get("status") == "incomplete" and (r.get("incomplete_details") or {}).get("reason") == "max_output_tokens"
    return extract_json(text), truncated


def _openai_chat(model, system, messages, use_web, registry, angle, max_tokens, emit, usage):
    body = {"model": model, "instructions": system, "max_output_tokens": max_tokens + 8000,
            "input": [{"role": m["role"], "content": m["content"]} for m in messages]}
    if use_web:
        body["tools"] = [_openai_search_tool(config.BLOCKED_DOMAINS)]
        body["max_tool_calls"] = 8
        body["include"] = ["web_search_call.action.sources"]
    return _openai_absorb(_openai_create(body, emit), registry, angle, emit, usage)


# ================================================================== Gemini
def _gemini_call(model: str, body: dict, emit: Emit, api_key: str = "", timeout: int = 900) -> dict:
    key = api_key or config.GEMINI_API_KEY
    if not key:
        raise llm.APIError("Chave do Gemini não configurada (Configurações → GEMINI_API_KEY).")
    model = model.removeprefix("models/")
    r = http_json(f"{config.GEMINI_BASE_URL}/models/{model}:generateContent", body, {"x-goog-api-key": key},
                  timeout=timeout, on_retry=lambda m: emit("warn", m))
    if not r.get("candidates"):
        fb = r.get("promptFeedback") or {}
        raise llm.APIError(f"Gemini não retornou resposta ({fb.get('blockReason', 'sem candidatos')}).")
    return r


def _gemini_usage(usage: dict, r: dict, searches: int = 0) -> None:
    u = r.get("usageMetadata") or {}
    usage["input_tokens"] = usage.get("input_tokens", 0) + (u.get("promptTokenCount") or 0) + (u.get("toolUsePromptTokenCount") or 0)
    usage["output_tokens"] = usage.get("output_tokens", 0) + (u.get("candidatesTokenCount") or 0) + (u.get("thoughtsTokenCount") or 0)
    usage["cache_read_input_tokens"] = usage.get("cache_read_input_tokens", 0) + (u.get("cachedContentTokenCount") or 0)
    usage["web_search_requests"] = usage.get("web_search_requests", 0) + searches


def _resolve_redirects(urls: list) -> dict:
    """O Gemini devolve links de redirecionamento (vertexaisearch…); tenta obter o endereço real da página."""
    def one(u):
        if "vertexaisearch.cloud.google.com" not in u:
            return u, u
        try:
            req = urllib.request.Request(u, method="HEAD", headers={"user-agent": "Mozilla/5.0 (CTI agent)"})
            with urllib.request.urlopen(req, timeout=8) as r:
                return u, r.geturl()
        except urllib.error.HTTPError as e:  # alguns sites recusam HEAD mas o redirecionamento já aconteceu
            return u, e.geturl() if e.geturl() and "vertexaisearch" not in e.geturl() else u
        except Exception:  # noqa: BLE001
            return u, u
    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(pool.map(one, list(dict.fromkeys(urls))))


def _gemini_absorb(r: dict, registry, angle: str, emit: Emit, usage: dict) -> str:
    cand = (r.get("candidates") or [{}])[0]
    parts = (cand.get("content") or {}).get("parts") or []
    text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
    gm = cand.get("groundingMetadata") or {}
    queries = gm.get("webSearchQueries") or []
    for q in queries:
        emit("search", q, angle=angle)
    chunks = gm.get("groundingChunks") or []
    real = _resolve_redirects([(c.get("web") or {}).get("uri", "") for c in chunks if (c.get("web") or {}).get("uri")])
    chunk_ids = []
    for c in chunks:
        w = c.get("web") or {}
        uri = real.get(w.get("uri", ""), w.get("uri", ""))
        title = w.get("title", "")
        if title and "." in title and " " not in title and urlsplit(uri).netloc.endswith(title):
            title = ""  # o Gemini costuma usar o domínio como título; o registro usa a URL até haver título melhor
        chunk_ids.append(registry.add(uri, title, "", "search", angle) if uri else "")
    # páginas lidas pela ferramenta url_context
    for m in (cand.get("urlContextMetadata") or {}).get("urlMetadata") or []:
        u = m.get("retrievedUrl")
        if u and str(m.get("urlRetrievalStatus", "")).endswith("SUCCESS"):
            emit("fetch", u, angle=angle)
            registry.add(u, "", "", "fetch", angle)
    # converte groundingSupports em marcadores [S#], localizando o trecho citado no texto
    inserts, cursor = [], 0
    for s in gm.get("groundingSupports") or []:
        seg = s.get("segment") or {}
        ids = []
        for i in s.get("groundingChunkIndices") or []:
            if 0 <= i < len(chunk_ids) and chunk_ids[i]:
                w = chunks[i].get("web") or {}
                registry.cite(real.get(w.get("uri", ""), w.get("uri", "")))
                ids.append(chunk_ids[i])
        if not ids:
            continue
        seg_text = seg.get("text") or ""
        pos = text.find(seg_text, max(0, cursor - 200)) if seg_text else -1
        if pos >= 0:
            end = pos + len(seg_text)
        else:  # índices do Gemini são em bytes UTF-8
            try:
                end = len(text.encode("utf-8")[:int(seg.get("endIndex", 0))].decode("utf-8", errors="ignore"))
            except Exception:  # noqa: BLE001
                continue
        cursor = end
        inserts.append((end, ids))
    _gemini_usage(usage, r, len(queries))
    if cand.get("finishReason") == "MAX_TOKENS":
        emit("warn", "Resposta do Gemini cortada pelo limite de tokens.", angle=angle)
    return _insert_markers(text, inserts)


def _gemini_research(model, system, prompt, limits, registry, angle, emit, usage):
    tools = [{"google_search": {}}]
    if limits["fetches"]:
        tools.append({"url_context": {}})
    extra = (f"\n\nFaça cerca de {limits['searches']} buscas com termos variados e leia na íntegra os relatórios mais "
             f"relevantes (até {limits['fetches']} páginas).")
    if limits.get("blocked"):
        extra += f" Não use como fonte estes domínios: {', '.join(limits['blocked'])}."
    body = {"systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": prompt + extra}]}],
            "tools": tools, "generationConfig": {"maxOutputTokens": 32000}}
    try:
        r = _gemini_call(model, body, emit)
    except llm.APIError as e:
        if "HTTP 400" not in str(e) or len(body["tools"]) == 1 or is_context_error(e):
            raise  # erro de contexto: a frente é repetida com limites menores pelo agente
        emit("warn", "Este modelo Gemini não aceita leitura de URLs junto com a busca; seguindo só com a busca.", angle=angle)
        body["tools"] = [{"google_search": {}}]
        r = _gemini_call(model, body, emit)
    return _gemini_absorb(r, registry, angle, emit, usage)


def _gemini_structured(model, system, prompt, schema, max_tokens, emit, usage, suffix=""):
    prompt = prompt + (suffix or "")
    body = {"systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"maxOutputTokens": max_tokens + 16000, "responseMimeType": "application/json",
                                 "responseJsonSchema": schema}}
    try:
        r = _gemini_call(model, body, emit)
    except llm.APIError as e:
        if "HTTP 400" not in str(e):
            raise
        emit("warn", "O modelo recusou o esquema JSON; usando modo JSON simples.")
        body["generationConfig"].pop("responseJsonSchema")
        body["contents"][0]["parts"][0]["text"] = prompt + "\n\nResponda somente com o objeto JSON, seguindo o esquema:\n" + json.dumps(schema)
        r = _gemini_call(model, body, emit)
    _gemini_usage(usage, r)
    cand = r["candidates"][0]
    text = "".join(p.get("text", "") for p in (cand.get("content") or {}).get("parts") or [] if not p.get("thought"))
    return extract_json(text), cand.get("finishReason") == "MAX_TOKENS"


def _gemini_chat(model, system, messages, use_web, registry, angle, max_tokens, emit, usage):
    body = {"systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]}
                         for m in messages],
            "generationConfig": {"maxOutputTokens": max_tokens + 8000}}
    if use_web:
        body["tools"] = [{"google_search": {}}, {"url_context": {}}]
    return _gemini_absorb(_gemini_call(model, body, emit), registry, angle, emit, usage)


# ================================================================ interface pública
_IMPL = {
    "anthropic": (_anthropic_research, _anthropic_structured, _anthropic_chat),
    "openai": (_openai_research, _openai_structured, _openai_chat),
    "gemini": (_gemini_research, _gemini_structured, _gemini_chat),
    # DeepSeek: endpoint compatível com a Messages API da Anthropic (mesmos blocos e citações)
    "deepseek": (lambda *a: _anthropic_research(*a, flavor="deepseek"),
                 lambda *a: _anthropic_structured(*a, flavor="deepseek"),
                 lambda *a: _anthropic_chat(*a, flavor="deepseek")),
}


def _impl(provider: str, idx: int):
    if provider not in _IMPL:
        raise llm.APIError(f"Provedor desconhecido: {provider}")
    return _IMPL[provider][idx]


def _guarded(provider: str, estimate: int, usage: Optional[dict], emit: Emit, fn):
    """Executa fn(usage) respeitando o limite de tokens por minuto e registra o consumo real."""
    usage = usage if usage is not None else {}
    before = usage.get("input_tokens", 0)
    slot = ratelimit.acquire(provider, estimate, on_wait=lambda m: emit("warn", m))
    try:
        return fn(usage)
    finally:
        ratelimit.settle(slot, usage.get("input_tokens", 0) - before)


def research(provider: str, model: str, system: str, prompt: str, limits: dict, registry, angle: str = "",
             emit: Emit = _noop, usage: Optional[dict] = None) -> str:
    """limits: {"searches", "fetches", "blocked", "fetch_tokens", "budget"}"""
    est = 2 * (limits["searches"] * 3500 + limits["fetches"] * limits.get("fetch_tokens", 15000)) + est_tokens(prompt)
    return _guarded(provider, est, usage, emit,
                    lambda u: _impl(provider, 0)(model, system, prompt, limits, registry, angle, emit, u))


def structured(provider: str, model: str, system: str, prompt: str, schema: dict, max_tokens: int,
               emit: Emit = _noop, usage: Optional[dict] = None, suffix: str = ""):
    """Devolve (objeto_ou_None, foi_truncado). `suffix` vai depois da parte fixa do prompt (que fica em cache)."""
    return _guarded(provider, est_tokens(system + prompt + suffix) + 4000, usage, emit,
                    lambda u: _impl(provider, 1)(model, system, prompt, schema, max_tokens, emit, u, suffix))


def chat(provider: str, model: str, system: str, messages: list, use_web: bool = False, registry=None, angle: str = "",
         max_tokens: int = 8000, emit: Emit = _noop, usage: Optional[dict] = None) -> str:
    """messages: [{"role": "user"|"assistant", "content": str}]"""
    if registry is None:
        class _Null:
            def add(self, *a, **k): return ""
            def cite(self, *a, **k): return ""
        registry = _Null()
    est = est_tokens(system + "".join(str(m["content"]) for m in messages)) + (40000 if use_web else 0)
    return _guarded(provider, est, usage, emit,
                    lambda u: _impl(provider, 2)(model, system, messages, use_web, registry, angle, max_tokens, emit, u))


def test(provider: str, model: str, api_key: str = "") -> str:
    """Chamada mínima para validar chave e modelo. Devolve uma mensagem de sucesso ou levanta APIError."""
    if provider in ("anthropic", "deepseek"):
        r = _send(provider, {"model": model, "max_tokens": 5, "messages": [{"role": "user", "content": "ping"}]},
                  timeout=30, max_retries=0, api_key=api_key)
        return f"Conexão OK com {r.get('model') or model}."
    if provider == "openai":
        key = api_key or config.OPENAI_API_KEY
        if not key:
            raise llm.APIError("Chave da OpenAI não informada.")
        r = http_json(f"{config.OPENAI_BASE_URL}/responses", {"model": model, "input": "ping", "max_output_tokens": 16},
                      _openai_headers(key), timeout=60, retries=0)
        return f"Conexão OK com {r.get('model') or model}."
    if provider == "gemini":
        _gemini_call(model, {"contents": [{"role": "user", "parts": [{"text": "ping"}]}],
                             "generationConfig": {"maxOutputTokens": 16}}, _noop, api_key=api_key, timeout=60)
        return f"Conexão OK com {model}."
    raise llm.APIError(f"Provedor desconhecido: {provider}")
