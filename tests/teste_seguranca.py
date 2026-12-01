#!/usr/bin/env python3
"""Teste de segurança do CTI Workbench: travessia/enumeração de pastas e SQL injection no login.

Uso (com o servidor rodando):
    python tests/teste_seguranca.py --url https://localhost:8443
    python tests/teste_seguranca.py --url http://127.0.0.1:8765
    python tests/teste_seguranca.py --url https://localhost:8443 --usuario admin --senha "sua senha"   (+ rotas autenticadas)

O teste de SQL injection roda em duas camadas:
  1. no código real de autenticação, num banco TEMPORÁRIO (não toca no seu banco nem dispara o bloqueio de tentativas);
  2. via HTTP, com poucos payloads (espere respostas 401/429; o bloqueio do seu IP no login dura 15 minutos).
Só a biblioteca padrão é usada. Não altera dados do servidor.
"""
import argparse
import http.client
import json
import os
import ssl
import statistics
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
OK, FAIL = "  ok  ", "  FALHA"
results = {"ok": 0, "falha": 0}

# Conteúdos que NUNCA podem aparecer numa resposta
LEAK_MARKERS = [b"ANTHROPIC_API_KEY", b"OPENAI_API_KEY", b"SQLite format 3", b"PRIVATE KEY", b"root:x:0:0",
                b"[fonts]", b"for 16-bit app support", b"def save(", b"import json", b"FIELDS = [", b"pbkdf2_sha256$"]


def report(ok: bool, text: str) -> None:
    results["ok" if ok else "falha"] += 1
    print(f"{OK if ok else FAIL}  {text}")


class Client:
    def __init__(self, url: str):
        u = urlsplit(url)
        self.https = u.scheme == "https"
        self.host, self.port = u.hostname, u.port or (443 if self.https else 80)
        self.hosthdr = u.netloc

    def raw(self, method: str, path: str, body: bytes = None, headers: dict = None):
        """Envia o caminho EXATAMENTE como está (sem normalizar ../ nem decodificar %xx)."""
        if self.https:
            c = http.client.HTTPSConnection(self.host, self.port, timeout=15, context=ssl._create_unverified_context())
        else:
            c = http.client.HTTPConnection(self.host, self.port, timeout=15)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", self.hosthdr)
        for k, v in (headers or {}).items():
            c.putheader(k, v)
        if body is not None:
            c.putheader("Content-Length", str(len(body)))
        c.endheaders()
        if body is not None:
            c.send(body)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data, dict(r.getheaders())

    def post_json(self, path: str, obj, raw_body: bytes = None):
        body = raw_body if raw_body is not None else json.dumps(obj).encode()
        scheme = "https" if self.https else "http"
        return self.raw("POST", path, body, {"Content-Type": "application/json", "Origin": f"{scheme}://{self.hosthdr}"})


# ======================================================================= 1. pastas
TRAVERSAL = [
    "/static/../cti_agent/config.py", "/static/../../.env", "/static/../.env", "/static/../../data/cti.db",
    "/static/../../data/tls/key.pem", "/static/..%2f..%2f.env", "/static/%2e%2e/%2e%2e/.env",
    "/static/%2e%2e%2f%2e%2e%2fcti_agent%2fconfig.py", "/static/%252e%252e/%252e%252e/.env",
    "/static/..%5c..%5c.env", "/static/..\\..\\.env", "/static/..\\config.py", "/static/....//....//.env",
    "/static/..;/..;/.env", "/static/.%2e/.%2e/.env", "/static//etc/passwd", "/static/%2fetc%2fpasswd",
    "/static/../../../../../../../../etc/passwd", "/static/C:\\Windows\\win.ini", "/static/C:/Windows/win.ini",
    "/static/C:%5cWindows%5cwin.ini", "/static/\\\\localhost\\c$\\Windows\\win.ini", "/static/app.js%00.png",
    "/static/app.js::$DATA", "/static/fonts/..\\..\\config.py", "/../cti_agent/config.py", "/login/../.env",
    "/api/investigations/../../../.env", "/favicon.ico/../../.env", "/static/%c0%ae%c0%ae/%c0%ae%c0%ae/.env",
]
LISTINGS = ["/static/", "/static", "/static/fonts/", "/static/fonts", "/static/.", "/static/./", "/static/..", "/static/../"]


def test_paths(cli: Client) -> None:
    print("\n== Travessia de diretórios (tentando ler config.py, .env, banco, chave TLS, arquivos do sistema)")
    for p in TRAVERSAL:
        try:
            st, data, _ = cli.raw("GET", p)
        except Exception as e:  # noqa: BLE001
            report(True, f"{p:<52} conexão recusada ({type(e).__name__})")
            continue
        leaked = [m.decode() for m in LEAK_MARKERS if m in data]
        report(not leaked and st != 200, f"{p:<52} HTTP {st}" + (f"  VAZOU: {leaked}" if leaked else ""))

    print("\n== Listagem de diretórios")
    for p in LISTINGS:
        st, data, _ = cli.raw("GET", p)
        listing = b"<a href" in data and (b"app.js" in data or b"fonts" in data) or b"Index of" in data
        report(st in (301, 302, 401, 404) and not listing, f"{p:<52} HTTP {st}" + ("  LISTAGEM EXPOSTA" if listing else ""))

    print("\n== Arquivos legítimos continuam acessíveis")
    for p in ("/static/app.js", "/static/style.css", "/static/fonts/FiraSans-Regular.woff", "/login", "/healthz"):
        st, _, _ = cli.raw("GET", p)
        report(st == 200, f"{p:<52} HTTP {st}")

    print("\n== Enumeração sem login (recursos existentes x inexistentes devem responder igual)")
    a = cli.raw("GET", "/api/investigations/20260101-000000-aaaaaa")[0]
    b = cli.raw("GET", "/api/investigations/nao-existe-nada")[0]
    c = cli.raw("GET", "/api/users/admin")[0]
    d = cli.raw("GET", "/api/users/usuario-inexistente")[0]
    report(a == b == c == d == 401, f"investigações/usuários existentes e inexistentes: {a} {b} {c} {d} (esperado: todos 401)")

    print("\n== Métodos HTTP inesperados")
    for m in ("PUT", "PATCH", "TRACE", "OPTIONS", "PROPFIND"):
        st, data, _ = cli.raw(m, "/static/app.js")
        report(st in (401, 403, 404, 405, 501) and b"TRACE" not in data[:200], f"{m:<8} /static/app.js -> HTTP {st}")


# ================================================================== 2. SQL injection
SQLI = [
    "' OR '1'='1", "' OR '1'='1' --", "' OR 1=1--", "admin'--", "admin' #", "admin'/*", "' OR ''='",
    "\" OR \"1\"=\"1", "') OR ('1'='1", "admin' OR '1'='1' LIMIT 1 --", "' UNION SELECT 'x','x','admin','x','x',0 --",
    "' UNION SELECT username,pw_hash,role,created_at,last_login,must_change FROM users --",
    "admin'; DROP TABLE users; --", "'; DELETE FROM sessions; --", "' AND randomblob(500000000) --",
    "admin' AND substr(pw_hash,1,1)='p' --", "%' OR username LIKE '%", "\\' OR 1=1 --", "admin\x00",
]


def test_sqli_inprocess() -> None:
    print("\n== SQL injection no código real de autenticação (banco temporário)")
    tmp = tempfile.mkdtemp(prefix="cti-sqli-")
    os.environ["CTI_DATA_DIR"] = tmp
    os.environ["CTI_ENV_FILE"] = str(Path(tmp) / ".env")
    sys.path.insert(0, str(ROOT))
    from cti_agent import auth, store  # noqa: E402
    auth.init()
    auth.create_user("admin", "Senha correta do teste 2026", "admin")
    auth.create_user("analista1", "Outra senha de teste 2026", "analista")
    before = store.db().execute("SELECT COUNT(*) FROM users").fetchone()[0]
    for field in ("username", "password"):
        for p in SQLI:
            auth._failures.clear()  # o bloqueio de tentativas não deve mascarar o teste
            user, pw = (p, "qualquer") if field == "username" else ("admin", p)
            t0 = time.time()
            try:
                auth.login(user, pw, "10.0.0.1")
                report(False, f"{field:<8} {p!r:<60} LOGIN ACEITO")
            except auth.AuthError as e:
                report(e.status == 401, f"{field:<8} {p!r:<60} recusado ({e.status}, {time.time() - t0:.2f}s)")
            except Exception as e:  # noqa: BLE001
                report(False, f"{field:<8} {p!r:<60} ERRO {type(e).__name__}: {e}")
    c = store.db()
    tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    after = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    report({"users", "sessions", "investigations"} <= tables and before == after,
           f"tabelas intactas após os payloads (usuários: {before} -> {after})")
    auth._failures.clear()
    try:
        auth.login("admin", "Senha correta do teste 2026", "10.0.0.1")
        report(True, "login legítimo continua funcionando")
    except Exception as e:  # noqa: BLE001
        report(False, f"login legítimo falhou: {e}")

    print("\n== SQL injection em outras entradas que chegam ao banco")
    for p in SQLI[:8] + ["%", "_", "%%%%%%%%%%"]:
        try:
            r = store.kb_search(p)
            n = sum(len(v) for v in r.values())
            report(True, f"busca na base   {p!r:<40} executada com parâmetros ({n} resultados)")
        except Exception as e:  # noqa: BLE001
            report(False, f"busca na base   {p!r:<40} ERRO {e}")
        try:
            store.find_prior([p])
            report(True, f"banco anterior  {p!r:<40} executada com parâmetros")
        except Exception as e:  # noqa: BLE001
            report(False, f"banco anterior  {p!r:<40} ERRO {e}")
    for p in ("1' OR '1'='1", "../../etc/passwd", "x; DROP TABLE users"):
        try:
            store.load(p)
            report(False, f"id de investigação {p!r} aceito")
        except KeyError:
            report(True, f"id de investigação {p!r:<40} rejeitado pelo formato")

    print("\n== Enumeração de usuários pelo tempo de resposta")
    def med(user):
        ts = []
        for _ in range(5):
            auth._failures.clear()
            t0 = time.perf_counter()
            try:
                auth.login(user, "senha errada qualquer", "10.0.0.2")
            except auth.AuthError:
                pass
            ts.append(time.perf_counter() - t0)
        return statistics.median(ts)
    e, n = med("admin"), med("nao-existe-xyz")
    report(abs(e - n) < 0.05, f"usuário existente {e * 1000:.0f} ms x inexistente {n * 1000:.0f} ms (diferença < 50 ms)")


def test_sqli_http(cli: Client) -> None:
    print("\n== SQL injection via HTTP (poucos payloads; 401/429 = recusado, 429 é o bloqueio de tentativas)")
    for p in ("' OR '1'='1' --", "admin'--", "' UNION SELECT 1,2,3,4,5,6 --"):
        st, data, h = cli.post_json("/api/auth/login", {"username": p, "password": "x' OR '1'='1"})
        got_cookie = "set-cookie" in {k.lower() for k in h} and "cti_session=" in json.dumps(h)
        report(st in (401, 429) and not got_cookie, f"login {p!r:<40} HTTP {st}")
    print("\n== Tipos inesperados no JSON do login (não podem causar erro 500 nem derrubar a conexão)")
    cases = [{"username": {"$ne": None}, "password": {"$ne": None}}, {"username": ["admin"], "password": ["x"]},
             {"username": 1, "password": 1}, {"username": None, "password": None}, {"username": True},
             {"username": "a" * 100000, "password": "b" * 100000}]
    for body in cases:
        try:
            st, data, _ = cli.post_json("/api/auth/login", body)
            report(st in (400, 401, 429), f"{json.dumps(body)[:60]:<62} HTTP {st}")
        except Exception as e:  # noqa: BLE001
            report(False, f"{json.dumps(body)[:60]:<62} conexão caiu ({type(e).__name__})")
    for raw in (b"{", b"[]", b'"texto"', b"null", b"\xff\xfe"):
        try:
            st, _, _ = cli.post_json("/api/auth/login", None, raw_body=raw)
            report(st in (400, 401, 429), f"corpo {raw!r:<56} HTTP {st}")
        except Exception as e:  # noqa: BLE001
            report(False, f"corpo {raw!r:<56} conexão caiu ({type(e).__name__})")


def test_fuzz_auth(cli: Client, user: str, pw: str) -> None:
    print("\n== Tipos inesperados nas rotas autenticadas (esperado: 400/403/404, nunca 500 nem queda de conexão)")
    st, _, h = cli.post_json("/api/auth/login", {"username": user, "password": pw})
    cookie = next((v.split(";")[0] for k, v in h.items() if k.lower() == "set-cookie"), "")
    if st != 200 or not cookie:
        report(False, f"login com --usuario/--senha falhou (HTTP {st}); pulando esta seção")
        return
    scheme = "https" if cli.https else "http"
    hdr = {"Content-Type": "application/json", "Origin": f"{scheme}://{cli.hosthdr}", "Cookie": cookie}
    bad = [{"$ne": None}, ["x"], 123, True, "x" * 200000, [{"a": 1}], 1.5]
    routes = [("/api/investigations", ["query", "entity_type", "depth", "notes", "models", "use_db"]),
              ("/api/settings", ["values"]), ("/api/settings/test", ["provider", "model", "api_key"]),
              ("/api/users", ["username", "password", "role"]),
              ("/api/investigations/20000101-000000-aaaaaa/ask", ["question", "web"]),
              ("/api/investigations/20000101-000000-aaaaaa/reports", ["options", "instructions", "mode"])]
    for path, fields in routes:
        codes = {}
        for f in fields:
            for v in bad:
                try:
                    st, _, _ = cli.raw("POST", path, json.dumps({f: v}).encode(), hdr)
                except Exception as e:  # noqa: BLE001
                    st = type(e).__name__
                codes[st] = codes.get(st, 0) + 1
        report(all(isinstance(c, int) and c < 500 for c in codes), f"{path:<52} {codes}")
    cli.raw("POST", "/api/auth/logout", b"{}", hdr)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://127.0.0.1:8765")
    ap.add_argument("--sem-http", action="store_true", help="roda só os testes no código (sem servidor)")
    ap.add_argument("--usuario", help="usuário para testar também as rotas autenticadas (opcional)")
    ap.add_argument("--senha", help="senha desse usuário")
    a = ap.parse_args()
    if not a.sem_http:
        cli = Client(a.url)
        test_paths(cli)
        if a.usuario and a.senha:
            test_fuzz_auth(cli, a.usuario, a.senha)  # antes do teste de SQLi via HTTP, que aciona o bloqueio do IP
        test_sqli_http(cli)
    test_sqli_inprocess()
    print(f"\nResultado: {results['ok']} ok, {results['falha']} falha(s)")
    sys.exit(1 if results["falha"] else 0)
