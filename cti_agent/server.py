"""Servidor web local (biblioteca padrão): interface + API REST + eventos em tempo real (SSE)."""
import json
import mimetypes
import re
import ssl
import threading
from http.cookies import SimpleCookie
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import agent, auth, config, export, reports, store
from .attack_kb import KB
from .frameworks import DIAMOND_VERTICES, ENTITY_TYPES, KILL_CHAIN, RESEARCH_ANGLES

STATIC = Path(__file__).resolve().parent / "static"
INV_RE = re.compile(r"^/api/investigations/([a-z0-9\-]+)(/[a-z]+)?$")
REP_RE = re.compile(r"^/api/reports/([a-z0-9\-]+)$")
USR_RE = re.compile(r"^/api/users/([A-Za-z0-9._@\-]{3,64})(/password|/role)?$")
PUBLIC = {("GET", "/login"), ("GET", "/healthz"), ("GET", "/favicon.ico"), ("GET", "/api/auth/state"),
          ("POST", "/api/auth/login"), ("POST", "/api/auth/setup"), ("POST", "/api/auth/logout")}
ADMIN_PREFIXES = ("/api/settings", "/api/users")


class BadRequest(ValueError):
    """Entrada com formato inválido: vira resposta 400 (nunca 500)."""


def need(body: dict, **spec) -> None:
    """Valida tipos e tamanhos: need(body, campo=(tipos, tamanho_máximo_ou_None))."""
    for key, (types, maxlen) in spec.items():
        v = body.get(key)
        if v is None:
            continue
        if isinstance(v, bool) and bool not in (types if isinstance(types, tuple) else (types,)):
            raise BadRequest(f"Campo inválido: {key}")
        if not isinstance(v, types):
            raise BadRequest(f"Campo inválido: {key}")
        if maxlen and isinstance(v, (str, list, dict)) and len(v) > maxlen:
            raise BadRequest(f"Campo grande demais: {key}")


ROUTE_SPECS = [  # (regex da rota POST, especificação dos campos)
    (re.compile(r"^/api/investigations$"), {"query": (str, 2000), "entity_type": (str, 40), "depth": (str, 40),
                                            "notes": (str, 4000), "models": (dict, 4), "include_kb": (bool, None),
                                            "use_db": (bool, None), "use_web": (bool, None)}),
    (re.compile(r"^/api/settings$"), {"values": (dict, 200)}),
    (re.compile(r"^/api/settings/test$"), {"provider": (str, 32), "model": (str, 200), "api_key": (str, 500)}),
    (re.compile(r"^/api/investigations/[a-z0-9\-]+/ask$"), {"question": (str, 8000), "web": (bool, None),
                                                            "model": (dict, 2)}),
    (re.compile(r"^/api/investigations/[a-z0-9\-]+/reports$"), {"options": (dict, 50), "instructions": (str, 10000),
                                                                 "mode": (str, 20)}),
]


def validate_post(path: str, body: dict) -> None:
    for rx, spec in ROUTE_SPECS:
        if rx.match(path):
            need(body, **spec)
    if path == "/api/investigations" and isinstance(body.get("models"), dict):
        for role, c in body["models"].items():
            if role not in ("report", "research") or not isinstance(c, dict):
                raise BadRequest("Campo inválido: models")
            need(c, provider=(str, 32), model=(str, 200))
    if path == "/api/settings" and isinstance(body.get("values"), dict):
        for k, v in body["values"].items():
            ok = isinstance(v, (str, int, float)) and not isinstance(v, bool) or \
                (isinstance(v, list) and all(isinstance(x, str) for x in v))
            if not ok or len(str(v)) > 5000:
                raise BadRequest(f"Valor inválido: {k}")
    if path.endswith("/ask") and isinstance(body.get("model"), dict):
        need(body["model"], provider=(str, 32), model=(str, 200))
    if path.endswith("/reports") and isinstance(body.get("options"), dict):
        o = body["options"]
        need(o, title=(str, 300), author=(str, 200), audience=(str, 40), detail=(str, 40), language=(str, 20),
             tlp=(str, 40), attack_scope=(str, 40), defang=(bool, None), sections=(list, 40))
        if isinstance(o.get("sections"), list) and not all(isinstance(x, str) for x in o["sections"]):
            raise BadRequest("Campo inválido: sections")


def cookie_name() -> str:
    return "__Host-cti_session" if config.TLS else "cti_session"


class Server(ThreadingHTTPServer):
    daemon_threads = True
    ssl_ctx = None

    def finish_request(self, request, client_address):
        """Com TLS, o handshake acontece aqui (na thread da conexão), sem travar o laço que aceita conexões."""
        if self.ssl_ctx is None:
            return super().finish_request(request, client_address)
        request.settimeout(15)
        try:
            tls_sock = self.ssl_ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            return  # handshake falhou (ex.: alguém abriu http:// numa porta HTTPS)
        try:
            tls_sock.settimeout(None)
            self.RequestHandlerClass(tls_sock, client_address, self)
        finally:
            try:
                tls_sock.close()
            except OSError:
                pass

    def handle_error(self, request, client_address):
        import sys
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, ssl.SSLError, TimeoutError)):
            return  # cliente desconectou (aba fechada, recarregada): não é erro do servidor
        super().handle_error(request, client_address)


class Handler(BaseHTTPRequestHandler):
    server_version = "CTIWorkbench"
    sys_version = ""  # não revela a versão do Python no cabeçalho Server

    def log_message(self, fmt, *args):  # silencioso, exceto erros
        if args and str(args[1] if len(args) > 1 else "").startswith(("4", "5")):
            super().log_message(fmt, *args)

    # ---------------------------------------------------------------- utilitários
    def _send(self, status: int, body: bytes, ctype: str, extra: dict = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        if config.TLS:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, status: int = 200):
        self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _err(self, status: int, msg: str):
        self._json({"error": msg}, status)

    def _body(self) -> dict:
        raw = getattr(self, "_raw_body", b"")
        data = json.loads(raw.decode("utf-8")) if raw else {}
        if not isinstance(data, dict):
            raise ValueError("o corpo precisa ser um objeto JSON")
        return data

    def _host_ok(self) -> bool:
        """Só responde pelos nomes/IPs configurados (protege contra DNS rebinding)."""
        host = urlsplit("//" + (self.headers.get("Host") or "")).hostname or ""
        allowed = set(config.ALLOWED_HOSTS) | {"localhost", "127.0.0.1", "::1"}
        if config.HOST not in ("0.0.0.0", "::"):
            allowed.add(config.HOST)
        return host.lower() in allowed

    def _same_origin(self) -> bool:
        """Requisições que alteram dados precisam vir do próprio site (proteção contra CSRF)."""
        if self.headers.get("Sec-Fetch-Site") in ("cross-site", "same-site"):
            return False
        origin = self.headers.get("Origin")
        if origin:
            scheme = "https" if config.TLS else "http"
            return origin.rstrip("/").lower() == f"{scheme}://{self.headers.get('Host', '')}".lower()
        return True

    def _token(self) -> str:
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie") or "")
        except Exception:  # noqa: BLE001
            return ""
        m = c.get(cookie_name())
        return m.value if m else ""

    def _set_session_cookie(self, token: str, clear: bool = False) -> dict:
        attrs = f"Path=/; HttpOnly; SameSite=Strict; Max-Age={0 if clear else config.SESSION_HOURS * 3600}"
        if config.TLS:
            attrs += "; Secure"
        return {"Set-Cookie": f"{cookie_name()}={'' if clear else token}; {attrs}"}

    def _gate(self, method: str, path: str) -> bool:
        """Valida host, origem e sessão. Devolve False (e já responde) quando a requisição deve parar."""
        self.user = None
        self._raw_body = b""
        if method != "GET":
            # lê o corpo ANTES de qualquer recusa: responder com dados não lidos faz a conexão ser resetada
            # (o cliente veria "erro de rede" em vez do 401/403)
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > 1_000_000:
                self.close_connection = True
                self._err(413, "Corpo da requisição inválido ou grande demais.")
                return False
            self._raw_body = self.rfile.read(n) if n else b""
        if not self._host_ok():
            self._err(421, "Host não permitido. Inclua-o em Configurações → Segurança → Hosts permitidos.")
            return False
        if method != "GET":
            if not self._same_origin():
                self._err(403, "Origem não permitida.")
                return False
            if (self.headers.get("Content-Length") or "0") != "0" and \
                    not (self.headers.get("Content-Type") or "").startswith("application/json"):
                self._err(415, "Envie JSON.")
                return False
        self.user = auth.session_user(self._token())
        public = (method, path) in PUBLIC or path.startswith("/static/")
        if public:
            return True
        if not self.user:
            if method == "GET" and path in ("/", "/index.html"):
                self._send(302, b"", "text/plain", {"Location": "/login"})
            else:
                self._err(401, "Sessão expirada ou ausente. Entre novamente.")
            return False
        if self.user["must_change"] and path not in ("/api/auth/me", "/api/auth/password", "/", "/index.html"):
            self._err(403, "Troque a senha antes de continuar.")
            return False
        if path.startswith(ADMIN_PREFIXES) and self.user["role"] != "admin":
            self._err(403, "Apenas administradores.")
            return False
        if method == "POST" and path == "/api/attack/update" and self.user["role"] != "admin":
            self._err(403, "Apenas administradores.")
            return False
        return True

    def _ip(self) -> str:
        return self.client_address[0] if self.client_address else ""

    # ------------------------------------------------------------------- rotas
    def _safe(self, fn):
        try:
            fn()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, ssl.SSLError, TimeoutError):
            raise
        except Exception:  # noqa: BLE001 — nunca expõe detalhes internos ao cliente
            import traceback
            print(f"  Erro interno em {self.command} {urlsplit(self.path).path}:", flush=True)
            traceback.print_exc()
            try:
                self._err(500, "Erro interno.")
            except Exception:  # noqa: BLE001
                pass

    def do_GET(self):
        self._safe(self._do_GET)

    def do_POST(self):
        self._safe(self._do_POST)

    def do_DELETE(self):
        self._safe(self._do_DELETE)

    def _do_GET(self):
        url = urlsplit(self.path)
        path, qs = url.path, parse_qs(url.query)
        if not self._gate("GET", path):
            return
        if path == "/healthz":
            return self._send(200, b"ok", "text/plain")
        if path == "/login":
            if self.user:
                return self._send(302, b"", "text/plain", {"Location": "/"})
            return self._static("login.html")
        if path == "/api/auth/state":
            return self._json({"setup_required": auth.user_count() == 0, "tls": config.TLS,
                               "user": self._public_user()})
        if path == "/api/auth/me":
            return self._json({"user": self._public_user()})
        if path == "/api/users":
            return self._json({"users": auth.list_users(), "roles": auth.ROLES})
        if path in ("/", "/index.html"):
            return self._static("index.html")
        if path == "/favicon.ico":
            return self._static("favicon.svg")
        if path.startswith("/static/"):
            return self._static(path[len("/static/"):])
        if path == "/api/status":
            return self._json({
                "api_key": not config.missing_keys(), "missing_keys": config.missing_keys(),
                "provider": config.PROVIDER, "research_provider": config.RESEARCH_PROVIDER,
                "model": config.MODEL, "research_model": config.RESEARCH_MODEL,
                "providers": dict(config.PROVIDER_OPTIONS), "configured_providers": config.configured_providers(),
                "model_suggestions": __import__("cti_agent.providers", fromlist=["x"]).MODEL_SUGGESTIONS,
                "attack": KB.status(), "depths": {k: v["label"] for k, v in config.DEPTHS.items()},
                "entity_types": ENTITY_TYPES,
                "angles": {"banco": "Banco de dados local", **{k: v["label"] for k, v in RESEARCH_ANGLES.items()}},
                "report_options": reports.options_meta(), "kb": store.kb_stats(),
                "kill_chain": KILL_CHAIN, "diamond": DIAMOND_VERTICES, "tactics": KB.tactics(),
                "user": self._public_user(), "tls": config.TLS})
        if path == "/api/settings":
            return self._json(config.public_settings())
        if path == "/api/attack/search":
            return self._json(KB.search((qs.get("q") or [""])[0]))
        if path == "/api/investigations":
            return self._json(store.list_all())
        if path == "/api/kb/search":
            return self._json(store.kb_search((qs.get("q") or [""])[0]))
        if path == "/api/kb/stats":
            return self._json(store.kb_stats())
        if path == "/api/kb/prior":
            q = (qs.get("q") or [""])[0].strip()
            terms = [q]
            for m in KB.search(q, limit=3):
                if m["exact"]:
                    terms += [m["name"]] + m["aliases"]
            return self._json(store.find_prior(terms, limit=5) if len(q) >= 2 else [])
        m = INV_RE.match(path)
        if m:
            inv_id, sub = m.group(1), (m.group(2) or "")
            if sub == "/events":
                return self._events(inv_id)
            try:
                rec = self._record(inv_id)
            except KeyError:
                return self._err(404, "investigação não encontrada")
            if sub == "":
                return self._json(rec)
            if sub == "/export":
                return self._export(rec, (qs.get("format") or ["md"])[0])
        return self._err(404, "não encontrado")

    def _do_POST(self):
        path = urlsplit(self.path).path
        if not self._gate("POST", path):
            return
        try:
            body = self._body()
        except Exception:
            return self._err(400, "JSON inválido")
        try:
            validate_post(path, body)
        except BadRequest as e:
            return self._err(400, str(e))
        if path.startswith("/api/auth/") or path.startswith("/api/users"):
            try:
                return self._auth_post(path, body)
            except auth.AuthError as e:
                return self._err(e.status, str(e))
        if path == "/api/investigations":
            q = (body.get("query") or "").strip()
            if len(q) < 2:
                return self._err(400, "Informe o grupo, ataque ou malware a pesquisar.")
            try:
                models = agent.resolve_models(body.get("models"))
            except ValueError as e:
                return self._err(400, str(e))
            used = [m.split(":")[0] for m in models.values()]
            if config.missing_keys(used):
                return self._err(400, "Falta a chave de API de: " + ", ".join(config.missing_keys(used)) +
                                 ". Informe-a em Configurações ou escolha outro provedor.")
            use_db, use_web = bool(body.get("use_db", True)), bool(body.get("use_web", True))
            inv_id = agent.start_investigation(q, body.get("entity_type", "auto"), body.get("depth", "padrao"),
                                               body.get("notes", ""), bool(body.get("include_kb", True)), use_db, use_web,
                                               models)
            return self._json({"id": inv_id}, 201)
        if path == "/api/settings":
            old_domains = list(config.ATTACK_DOMAINS)
            try:
                changed = config.save(body.get("values") or {})
            except ValueError as e:
                return self._err(400, str(e))
            except OSError as e:
                return self._err(500, f"Não foi possível gravar o .env: {e}")
            restart = [k for k in changed if config.FIELD_BY_KEY[k].get("restart")]
            if config.ATTACK_DOMAINS != old_domains:
                threading.Thread(target=KB.ensure_loaded, kwargs={"force_update": True}, daemon=True).start()
            return self._json({"changed": sorted(changed), "restart_required": restart, "settings": config.public_settings()})
        if path == "/api/settings/test":
            return self._test_api(body)
        if path == "/api/attack/update":
            threading.Thread(target=KB.ensure_loaded, kwargs={"force_update": True}, daemon=True).start()
            return self._json({"ok": True, "msg": "Atualização da base ATT&CK iniciada."})
        m = INV_RE.match(path)
        if m and m.group(2) == "/reports":
            if agent.get_live(m.group(1)):
                return self._err(409, "Aguarde a investigação terminar.")
            try:
                return self._json(reports.generate(m.group(1), body.get("options") or {}, body.get("instructions", ""),
                                                   body.get("mode", "auto")), 201)
            except KeyError:
                return self._err(404, "investigação não encontrada")
            except Exception as e:  # noqa: BLE001
                return self._err(500, str(e))
        if m and m.group(2) == "/restructure":
            try:
                agent.restructure(m.group(1))
            except KeyError:
                return self._err(404, "investigação não encontrada")
            except RuntimeError as e:
                return self._err(409, str(e))
            return self._json({"ok": True})
        if m and m.group(2) == "/ask":
            q = (body.get("question") or "").strip()
            if not q:
                return self._err(400, "Pergunta vazia.")
            if agent.get_live(m.group(1)):
                return self._err(409, "Aguarde a investigação terminar.")
            try:
                return self._json(agent.ask(m.group(1), q[:4000], bool(body.get("web", True)), body.get("model")))
            except KeyError:
                return self._err(404, "investigação não encontrada")
            except agent.AskError as e:
                return self._err(e.status, str(e))
        return self._err(404, "não encontrado")

    def _do_DELETE(self):
        path = urlsplit(self.path).path
        if not self._gate("DELETE", path):
            return
        um = USR_RE.match(path)
        if um and not um.group(2):
            try:
                auth.delete_user(um.group(1), self.user["username"])
            except auth.AuthError as e:
                return self._err(e.status, str(e))
            return self._json({"ok": True})
        rm = REP_RE.match(urlsplit(self.path).path)
        if rm:
            store.delete_custom_report(rm.group(1))
            return self._json({"ok": True})
        m = INV_RE.match(urlsplit(self.path).path)
        if m and not m.group(2):
            if agent.get_live(m.group(1)):
                return self._err(409, "Investigação em andamento.")
            try:
                store.delete(m.group(1))
            except KeyError:
                return self._err(404, "não encontrada")
            return self._json({"ok": True})
        return self._err(404, "não encontrado")

    # ------------------------------------------------------------- autenticação
    def _public_user(self):
        u = getattr(self, "user", None)
        if not u:
            return None
        return {"username": u["username"], "role": u["role"], "role_label": auth.ROLES.get(u["role"], u["role"]),
                "must_change": u["must_change"]}

    def _auth_post(self, path: str, body: dict):
        ua = self.headers.get("User-Agent", "")
        limits = {"username": 64, "password": 1024, "current": 1024, "new": 1024, "code": 64, "role": 32}
        for k, mx in limits.items():
            v = body.get(k)
            if v is None:
                continue
            if not isinstance(v, str) or len(v) > mx:
                raise auth.AuthError("Dados de acesso inválidos.", 400)
        if path == "/api/auth/login":
            token, u = auth.login(body.get("username", ""), body.get("password", ""), self._ip(), ua)
            payload = json.dumps({"ok": True, "must_change": bool(u["must_change"])}).encode()
            return self._send(200, payload, "application/json", self._set_session_cookie(token))
        if path == "/api/auth/setup":
            token = auth.setup_admin(body.get("code", ""), body.get("username", ""), body.get("password", ""), self._ip(), ua)
            return self._send(200, b'{"ok": true}', "application/json", self._set_session_cookie(token))
        if path == "/api/auth/logout":
            auth.logout(self._token())
            return self._send(200, b'{"ok": true}', "application/json", self._set_session_cookie("", clear=True))
        if path == "/api/auth/password":
            u = auth.get_user(self.user["username"])
            auth.check_lock(self._ip(), u["username"])
            if not auth.verify_password(body.get("current", ""), u["pw_hash"]):
                auth._register_failure(self._ip(), u["username"])
                raise auth.AuthError("Senha atual incorreta.", 403)
            if body.get("current") == body.get("new"):
                raise auth.AuthError("A nova senha precisa ser diferente da atual.")
            auth.set_password(u["username"], body.get("new", ""), keep_token_hash=self.user["token_hash"])
            return self._json({"ok": True, "msg": "Senha alterada. As outras sessões foram encerradas."})
        # administração de usuários (já restrito a administradores no _gate)
        if path == "/api/users":
            auth.create_user(body.get("username", ""), body.get("password", ""), body.get("role", "analista"),
                             must_change=bool(body.get("must_change", True)))
            return self._json({"ok": True}, 201)
        um = USR_RE.match(path)
        if um and um.group(2) == "/password":
            if not auth.get_user(um.group(1)):
                raise auth.AuthError("Usuário não encontrado.", 404)
            auth.set_password(um.group(1), body.get("password", ""), must_change=True)
            return self._json({"ok": True, "msg": "Senha redefinida; o usuário deverá trocá-la no próximo acesso."})
        if um and um.group(2) == "/role":
            auth.set_role(um.group(1), body.get("role", ""), self.user["username"])
            return self._json({"ok": True})
        raise auth.AuthError("Não encontrado.", 404)

    # ------------------------------------------------------------------ handlers
    def _record(self, inv_id: str) -> dict:
        live = agent.get_live(inv_id)
        if live:
            with live.registry.lock:
                live.rec["sources"] = [dict(s) for s in live.registry.items]
            return {**live.rec, "custom_reports": []}
        return store.load(inv_id)

    def _test_api(self, body: dict):
        """Chamada mínima para validar chave e modelo de um provedor (aceita chave ainda não salva)."""
        from . import llm, providers
        prov = body.get("provider") or config.PROVIDER
        model = (body.get("model") or "").strip() or config.DEFAULT_MODELS.get(prov, "")
        try:
            return self._json({"ok": True, "msg": providers.test(prov, model, (body.get("api_key") or "").strip())})
        except llm.APIError as e:
            return self._json({"ok": False, "msg": str(e)[:400]})

    def _static(self, name: str):
        p = (STATIC / name).resolve()
        if STATIC not in p.parents or not p.is_file():
            return self._err(404, "arquivo não encontrado")
        ctype = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype.endswith("javascript"):
            ctype += "; charset=utf-8"
        self._send(200, p.read_bytes(), ctype, {
            "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                                       "connect-src 'self'; frame-ancestors 'none'"})

    def _export(self, rec: dict, fmt: str):
        name = re.sub(r"[^A-Za-z0-9_-]+", "_", (rec.get("report") or {}).get("entity", {}).get("name") or rec["query"])[:60]
        if fmt == "md":
            data, ctype, ext = export.to_markdown(rec).encode("utf-8"), "text/markdown; charset=utf-8", "md"
        elif fmt == "json":
            data, ctype, ext = json.dumps(rec, ensure_ascii=False, indent=2).encode("utf-8"), "application/json", "json"
        elif fmt == "navigator":
            layer = rec.get("navigator_layer") or agent.navigator_layer(rec)
            data, ctype, ext = json.dumps(layer, ensure_ascii=False, indent=2).encode("utf-8"), "application/json", "layer.json"
        elif fmt == "iocs":
            data, ctype, ext = export.iocs_csv(rec).encode("utf-8"), "text/csv; charset=utf-8", "iocs.csv"
        else:
            return self._err(400, "formato inválido (md, json, navigator, iocs)")
        self._send(200, data, ctype, {"Content-Disposition": f'attachment; filename="cti_{name}.{ext}"'})

    def _events(self, inv_id: str):
        live = agent.get_live(inv_id)
        if not live:
            try:
                rec = store.load(inv_id)
            except KeyError:
                return self._err(404, "investigação não encontrada")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.close_connection = True

        def send(ev):
            self.wfile.write(f"data: {json.dumps(ev, ensure_ascii=False)}\n\n".encode("utf-8"))
            self.wfile.flush()

        try:
            if not live:
                for ev in rec.get("log", []):
                    send(ev)
                send({"kind": "end", "status": rec.get("status")})
                return
            cursor = 0
            while True:
                with live.cond:
                    if cursor >= len(live.events) and not live.done:
                        live.cond.wait(timeout=15)
                    new = live.events[cursor:]
                    finished = live.done
                cursor += len(new)
                for ev in new:
                    send(ev)
                if not new and not finished:
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                if finished and cursor >= len(live.events):
                    send({"kind": "end", "status": live.rec.get("status")})
                    return
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, OSError):
            return  # o navegador fechou ou trocou de página: encerra o stream sem registrar erro


def serve():
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    store.db()
    store.mark_interrupted()
    auth.init()
    threading.Thread(target=KB.ensure_loaded, daemon=True, name="attack-kb").start()
    httpd = Server((config.HOST, config.PORT), Handler)
    scheme = "http"
    if config.TLS:
        from . import tls
        httpd.ssl_ctx = tls.server_context()
        scheme = "https"
    shown = "localhost" if config.HOST in ("0.0.0.0", "::", "127.0.0.1") else config.HOST
    print(f"\n  Agente CTI rodando em  {scheme}://{shown}:{config.PORT}\n")
    if config.TLS:
        from . import tls
        print(f"  Certificado SHA-256: {tls.fingerprint()}")
    elif config.HOST in ("0.0.0.0", "::"):
        print("  ⚠  Aceitando conexões de outras máquinas SEM TLS: ative HTTPS em Configurações → Segurança.")
    if config.HOST in ("0.0.0.0", "::"):
        print(f"  Hosts permitidos: {', '.join(config.ALLOWED_HOSTS)}")
    if auth.SETUP_TOKEN:
        print("\n  ┌──────────────────────────────────────────────────────────────┐")
        print("  │  PRIMEIRO ACESSO: abra o site e crie o administrador com     │")
        print(f"  │  o código de configuração:   {auth.SETUP_TOKEN:<31} │")
        print("  └──────────────────────────────────────────────────────────────┘")
    if config.missing_keys():
        print(f"\n  ⚠  Falta chave de API ({', '.join(config.missing_keys())}) — configure em Configurações.")
    print(f"\n  Relatório: {config.PROVIDER}:{config.MODEL}   ·   Pesquisa: {config.RESEARCH_PROVIDER}:{config.RESEARCH_MODEL}")
    print(f"  Dados: {config.DATA_DIR}\n  Ctrl+C para encerrar.\n", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nEncerrando…")
        httpd.server_close()
