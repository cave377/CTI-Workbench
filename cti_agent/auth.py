"""Autenticação: usuários, senhas (PBKDF2-SHA256), sessões e proteção contra força bruta.

- Senhas: PBKDF2-HMAC-SHA256 com sal aleatório e 310 mil iterações (só a biblioteca padrão).
- Sessões: token aleatório de 256 bits no cookie (HttpOnly, SameSite=Strict, Secure com TLS);
  no banco fica apenas o SHA-256 do token, então um vazamento do banco não expõe sessões ativas.
- Primeiro acesso: sem usuários, o servidor imprime um código de configuração no terminal; só quem tem acesso
  ao terminal (ou às variáveis CTI_ADMIN_USER / CTI_ADMIN_PASSWORD) cria o administrador.
- Força bruta: 5 falhas em 15 minutos bloqueiam o IP e o usuário por 15 minutos.
"""
import hashlib
import hmac
import os
import re
import secrets
import threading
import time

from . import config, store

ITERATIONS = 310_000
MIN_PASSWORD = 10
ROLES = {"admin": "Administrador", "analista": "Analista"}
_USER_RE = re.compile(r"^[A-Za-z0-9._@\-]{3,64}$")
_DUMMY = None  # hash fictício para igualar o tempo de resposta quando o usuário não existe
_fail_lock = threading.Lock()
_failures: dict = {}  # chave (ip ou usuário) -> lista de instantes
SETUP_TOKEN = ""

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, pw_hash TEXT, role TEXT, created_at TEXT,
  last_login TEXT, must_change INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, username TEXT, created_at REAL, expires_at REAL,
  last_seen REAL, ip TEXT, user_agent TEXT);
CREATE INDEX IF NOT EXISTS ix_sessions_user ON sessions(username);
"""


class AuthError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ------------------------------------------------------------------------- senhas
def hash_password(password: str, salt: bytes = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, it, salt, digest = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(dk.hex(), digest)
    except (ValueError, AttributeError):
        return False


def check_password_policy(password: str, username: str = "") -> None:
    if len(password or "") < MIN_PASSWORD:
        raise AuthError(f"A senha precisa ter pelo menos {MIN_PASSWORD} caracteres.")
    if username and len(username) >= 4 and username.lower() in password.lower():
        raise AuthError("A senha não pode conter o nome de usuário.")
    if len(set(password)) < 5:
        raise AuthError("A senha é muito repetitiva.")


# ------------------------------------------------------------------------- banco
def init() -> None:
    """Cria as tabelas, aplica o administrador das variáveis de ambiente e prepara o primeiro acesso."""
    global _DUMMY, SETUP_TOKEN
    c = store.db()
    with store._lock:
        c.executescript(SCHEMA)
        c.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
        c.commit()
    _DUMMY = hash_password(secrets.token_hex(8))
    if not user_count():
        u, p = os.environ.get("CTI_ADMIN_USER", "").strip(), os.environ.get("CTI_ADMIN_PASSWORD", "")
        if u and p:
            try:
                create_user(u, p, "admin")
                print(f"  Administrador '{u}' criado a partir de CTI_ADMIN_USER/CTI_ADMIN_PASSWORD. "
                      "Remova CTI_ADMIN_PASSWORD da configuração depois do primeiro acesso.")
                return
            except AuthError as e:
                print(f"  ⚠  Não foi possível criar o administrador de CTI_ADMIN_USER/CTI_ADMIN_PASSWORD: {e} "
                      "Use o código de primeiro acesso abaixo ou corrija as variáveis e reinicie.")
        SETUP_TOKEN = "-".join(secrets.token_hex(3).upper() for _ in range(3))


def user_count() -> int:
    with store._lock:
        return store.db().execute("SELECT COUNT(*) FROM users").fetchone()[0]


def get_user(username: str):
    with store._lock:
        r = store.db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    return dict(r) if r else None


def list_users() -> list:
    with store._lock:
        rows = store.db().execute("SELECT username, role, created_at, last_login, must_change FROM users ORDER BY username").fetchall()
    return [dict(r) for r in rows]


def create_user(username: str, password: str, role: str = "analista", must_change: bool = False) -> None:
    username = (username or "").strip()
    if not _USER_RE.match(username):
        raise AuthError("Nome de usuário inválido (3 a 64 caracteres: letras, números, . _ @ -).")
    if role not in ROLES:
        raise AuthError("Papel inválido.")
    check_password_policy(password, username)
    if get_user(username):
        raise AuthError("Esse usuário já existe.", 409)
    with store._lock:
        c = store.db()
        c.execute("INSERT INTO users VALUES (?,?,?,?,?,?)", (username, hash_password(password), role,
                                                           time.strftime("%Y-%m-%d %H:%M:%S"), None, int(must_change)))
        c.commit()


def delete_user(username: str, acting: str) -> None:
    if username == acting:
        raise AuthError("Você não pode excluir o próprio usuário.")
    u = get_user(username)
    if not u:
        raise AuthError("Usuário não encontrado.", 404)
    if u["role"] == "admin" and sum(1 for x in list_users() if x["role"] == "admin") <= 1:
        raise AuthError("Não é possível excluir o último administrador.")
    with store._lock:
        c = store.db()
        c.execute("DELETE FROM users WHERE username=?", (username,))
        c.execute("DELETE FROM sessions WHERE username=?", (username,))
        c.commit()


def set_password(username: str, new_password: str, must_change: bool = False, keep_token_hash: str = "") -> None:
    check_password_policy(new_password, username)
    with store._lock:
        c = store.db()
        c.execute("UPDATE users SET pw_hash=?, must_change=? WHERE username=?", (hash_password(new_password), int(must_change), username))
        # encerra as outras sessões do usuário
        c.execute("DELETE FROM sessions WHERE username=? AND token_hash<>?", (username, keep_token_hash))
        c.commit()


def set_role(username: str, role: str, acting: str) -> None:
    if role not in ROLES:
        raise AuthError("Papel inválido.")
    if username == acting and role != "admin":
        raise AuthError("Você não pode remover o próprio acesso de administrador.")
    with store._lock:
        c = store.db()
        c.execute("UPDATE users SET role=? WHERE username=?", (role, username))
        c.commit()


# --------------------------------------------------------------------- força bruta
def _recent(key: str) -> list:
    now = time.time()
    lst = [t for t in _failures.get(key, []) if now - t < 900]
    _failures[key] = lst
    return lst


def check_lock(ip: str, username: str) -> None:
    with _fail_lock:
        for key in (f"ip:{ip}", f"user:{username.lower()}"):
            lst = _recent(key)
            if len(lst) >= 5:
                wait = int(900 - (time.time() - lst[0])) // 60 + 1
                raise AuthError(f"Muitas tentativas sem sucesso. Tente novamente em {wait} min.", 429)


def _register_failure(ip: str, username: str) -> None:
    with _fail_lock:
        for key in (f"ip:{ip}", f"user:{username.lower()}"):
            _recent(key).append(time.time())


def _clear_failures(ip: str, username: str) -> None:
    with _fail_lock:
        _failures.pop(f"ip:{ip}", None)
        _failures.pop(f"user:{username.lower()}", None)


# ------------------------------------------------------------------------ sessões
def _th(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def login(username: str, password: str, ip: str, user_agent: str = "") -> tuple:
    if not isinstance(username, str) or not isinstance(password, str) or len(username) > 64 or len(password) > 1024:
        raise AuthError("Usuário ou senha incorretos.", 401)
    username = username.strip()
    check_lock(ip, username)
    u = get_user(username)
    ok = verify_password(password or "", u["pw_hash"] if u else _DUMMY)
    if not (u and ok):
        _register_failure(ip, username)
        time.sleep(0.3)
        raise AuthError("Usuário ou senha incorretos.", 401)
    _clear_failures(ip, username)
    return _new_session(username, ip, user_agent), u


def _new_session(username: str, ip: str, user_agent: str) -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    with store._lock:
        c = store.db()
        c.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?,?)",
                  (_th(token), username, now, now + config.SESSION_HOURS * 3600, now, ip, (user_agent or "")[:200]))
        c.execute("UPDATE users SET last_login=? WHERE username=?", (time.strftime("%Y-%m-%d %H:%M:%S"), username))
        c.commit()
    return token


def session_user(token: str):
    """Devolve o usuário da sessão (com o hash do token) ou None se inválida/expirada."""
    if not token or len(token) > 200:
        return None
    th = _th(token)
    now = time.time()
    with store._lock:
        c = store.db()
        r = c.execute("SELECT s.username, s.expires_at, s.last_seen, u.role, u.must_change FROM sessions s "
                      "JOIN users u ON u.username = s.username WHERE s.token_hash=?", (th,)).fetchone()
        if not r:
            return None
        if r["expires_at"] < now:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
            c.commit()
            return None
        if now - r["last_seen"] > 60:
            c.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, th))
            c.commit()
    return {"username": r["username"], "role": r["role"], "must_change": bool(r["must_change"]), "token_hash": th}


def logout(token: str) -> None:
    with store._lock:
        c = store.db()
        c.execute("DELETE FROM sessions WHERE token_hash=?", (_th(token or ""),))
        c.commit()


def setup_admin(code: str, username: str, password: str, ip: str, user_agent: str = "") -> str:
    """Primeiro acesso: cria o administrador com o código impresso no terminal."""
    global SETUP_TOKEN
    if user_count():
        raise AuthError("A configuração inicial já foi feita.", 409)
    check_lock(ip, "__setup__")
    if not SETUP_TOKEN or not hmac.compare_digest((code or "").strip().upper(), SETUP_TOKEN):
        _register_failure(ip, "__setup__")
        raise AuthError("Código de configuração incorreto. Ele aparece no terminal onde o servidor foi iniciado.", 403)
    create_user(username, password, "admin")
    SETUP_TOKEN = ""
    return _new_session(username.strip(), ip, user_agent)
