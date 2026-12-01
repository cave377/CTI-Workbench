"""Configuração do agente CTI.

Os valores vêm do arquivo .env (editável pela página Configurações do site) e, na falta dele, das variáveis de ambiente.
Os outros módulos leem sempre `config.NOME`, então alterações feitas pelo site valem imediatamente
(exceto host/porta, que exigem reiniciar o servidor).
"""
import os
import re
import threading
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
# No Docker, CTI_ENV_FILE aponta para um .env dentro do volume de dados (as configurações feitas pelo site persistem)
ENV_PATH = Path(os.environ.get("CTI_ENV_FILE") or (BASE_DIR / ".env")).expanduser()
_lock = threading.Lock()

PROVIDER_OPTIONS = [["anthropic", "Anthropic (Claude)"], ["openai", "OpenAI"], ["gemini", "Google Gemini"], ["deepseek", "DeepSeek"]]
PROVIDER_KEYS = {"anthropic": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY", "gemini": "GEMINI_API_KEY",
                 "deepseek": "DEEPSEEK_API_KEY"}
DEFAULT_MODELS = {"anthropic": "claude-opus-5-5", "openai": "gpt-6.2-astra", "gemini": "gemini-3.8-flash",
                  "deepseek": "deepseek-flash"}

# Campos editáveis (pelo site e pelo .env). restart=True → só vale após reiniciar o servidor.
FIELDS = [
    {"key": "ANTHROPIC_API_KEY", "group": "Chaves de API", "label": "Anthropic (Claude)", "type": "secret", "default": "",
     "provider": "anthropic", "help": "console.anthropic.com. As chaves ficam salvas apenas no arquivo .env deste computador."},
    {"key": "OPENAI_API_KEY", "group": "Chaves de API", "label": "OpenAI", "type": "secret", "default": "",
     "provider": "openai", "help": "platform.openai.com → API keys."},
    {"key": "GEMINI_API_KEY", "group": "Chaves de API", "label": "Google Gemini", "type": "secret", "default": "",
     "provider": "gemini", "help": "aistudio.google.com → Get API key."},
    {"key": "DEEPSEEK_API_KEY", "group": "Chaves de API", "label": "DeepSeek", "type": "secret", "default": "",
     "provider": "deepseek", "help": "platform.deepseek.com → API keys. A busca web da DeepSeek funciona no modelo deepseek-flash."},
    {"key": "CTI_PROVIDER", "group": "Modelos padrão", "label": "Provedor do relatório", "type": "select", "default": "anthropic",
     "options": PROVIDER_OPTIONS, "help": "Pré-selecionados ao criar uma investigação (dá para trocar na própria tela). O modelo do relatório "
                                          "estrutura o relatório, responde às perguntas e redige os relatórios personalizados."},
    {"key": "CTI_MODEL", "group": "Modelos padrão", "label": "Modelo do relatório", "type": "model", "default": "claude-opus-5-5",
     "provider_field": "CTI_PROVIDER", "help": ""},
    {"key": "CTI_RESEARCH_PROVIDER", "group": "Modelos padrão", "label": "Provedor da pesquisa web", "type": "select", "default": "",
     "options": [["", "Igual ao do relatório"]] + PROVIDER_OPTIONS,
     "help": "Cada provedor usa a própria busca: Anthropic (web search/fetch), OpenAI (web_search) e Gemini (Google Search)."},
    {"key": "CTI_RESEARCH_MODEL", "group": "Modelos padrão", "label": "Modelo da pesquisa web", "type": "model", "default": "",
     "provider_field": "CTI_RESEARCH_PROVIDER",
     "help": "Vazio = modelo do relatório (ou o padrão do provedor escolhido). Um modelo mais barato aqui reduz bastante o custo."},
    {"key": "CTI_MAX_PARALLEL", "group": "Pesquisa", "label": "Sub-agentes em paralelo", "type": "int", "default": "2",
     "min": 1, "max": 6, "help": "Use 1 se aparecerem erros 429 (limite de requisições)."},
    {"key": "CTI_REPORT_MAX_TOKENS", "group": "Pesquisa", "label": "Tamanho máximo do relatório (tokens)", "type": "int",
     "default": "32000", "min": 4000, "max": 128000, "help": "Aumente se o relatório vier incompleto."},
    {"key": "CTI_BLOCKED_DOMAINS", "group": "Pesquisa", "label": "Domínios bloqueados como fonte", "type": "list", "default": "",
     "help": "Um por linha (ex.: site-de-baixa-qualidade.com). Não podem ser usados como fonte."},
    {"key": "CTI_CONTEXT_WINDOW", "group": "Limites e consumo", "label": "Janela de contexto — relatório (tokens)", "type": "int",
     "default": "0", "min": 0, "max": 10000000,
     "help": "0 = automático (Anthropic e OpenAI 200 mil, Gemini 1 milhão, DeepSeek 128 mil). Informe o valor do seu modelo para o agente "
             "compactar a entrada antes de estourar o limite."},
    {"key": "CTI_RESEARCH_CONTEXT_WINDOW", "group": "Limites e consumo", "label": "Janela de contexto — pesquisa (tokens)", "type": "int",
     "default": "0", "min": 0, "max": 10000000,
     "help": "0 = automático. Usada para dosar quanto cada frente lê das páginas e, perto do limite, encerrar a frente "
             "escrevendo o dossiê com o que já foi coletado."},
    {"key": "CTI_TPM_ANTHROPIC", "group": "Limites e consumo", "label": "Tokens de entrada por minuto — Anthropic", "type": "int",
     "default": "0", "min": 0, "max": 100000000,
     "help": "Limite da sua conta (Console → Limits; ex.: 500000). O agente espera antes de enviar uma chamada que o "
             "ultrapassaria. 0 = sem controle (apenas novas tentativas após erro 429)."},
    {"key": "CTI_TPM_OPENAI", "group": "Limites e consumo", "label": "Tokens por minuto — OpenAI", "type": "int", "default": "0",
     "min": 0, "max": 100000000, "help": "Limite TPM do modelo na sua organização (platform.openai.com → Limits). 0 = sem controle."},
    {"key": "CTI_TPM_GEMINI", "group": "Limites e consumo", "label": "Tokens de entrada por minuto — Gemini", "type": "int", "default": "0",
     "min": 0, "max": 100000000, "help": "Limite TPM do seu projeto (AI Studio → Rate limits). 0 = sem controle."},
    {"key": "CTI_TPM_DEEPSEEK", "group": "Limites e consumo", "label": "Tokens de entrada por minuto — DeepSeek", "type": "int",
     "default": "0", "min": 0, "max": 100000000, "help": "Limite da sua conta DeepSeek, se houver. 0 = sem controle."},
    {"key": "CTI_ATTACK_DOMAINS", "group": "Base MITRE ATT&CK", "label": "Matrizes ATT&CK", "type": "multi",
     "default": "enterprise-attack", "options": [["enterprise-attack", "Enterprise"], ["mobile-attack", "Mobile"], ["ics-attack", "ICS"]],
     "help": "Ao alterar, a base é baixada/reindexada em segundo plano."},
    {"key": "CTI_WEB_SEARCH_TOOL", "group": "Avançado", "label": "Versão da busca web (Anthropic)", "type": "select",
     "default": "web_search_20250305", "options": [["web_search_20250305", "web_search_20250305 (básica, todos os modelos)"],
                                                   ["web_search_20260209", "web_search_20260209 (filtragem dinâmica)"],
                                                   ["web_search_20260318", "web_search_20260318"]],
     "help": "As versões com filtragem dinâmica exigem modelos recentes."},
    {"key": "CTI_WEB_FETCH_TOOL", "group": "Avançado", "label": "Versão da leitura web (Anthropic)", "type": "select",
     "default": "web_fetch_20250910", "options": [["web_fetch_20250910", "web_fetch_20250910 (básica)"],
                                                  ["web_fetch_20260209", "web_fetch_20260209"], ["web_fetch_20260309", "web_fetch_20260309"],
                                                  ["web_fetch_20260318", "web_fetch_20260318"]], "help": ""},
    {"key": "OPENAI_REASONING", "group": "Avançado", "label": "Esforço de raciocínio (OpenAI)", "type": "select", "default": "",
     "options": [["", "Padrão do modelo"], ["low", "Baixo"], ["medium", "Médio"], ["high", "Alto"]],
     "help": "Mais esforço melhora pesquisas longas, mas gasta mais tokens e tempo."},
    {"key": "ANTHROPIC_BASE_URL", "group": "Avançado", "label": "URL base — Anthropic", "type": "url",
     "default": "https://api.anthropic.com", "help": "Altere só se usar um gateway/proxy compatível."},
    {"key": "OPENAI_BASE_URL", "group": "Avançado", "label": "URL base — OpenAI", "type": "url",
     "default": "https://api.openai.com/v1", "help": "Ex.: endpoint do Azure OpenAI (…/openai/v1)."},
    {"key": "GEMINI_BASE_URL", "group": "Avançado", "label": "URL base — Gemini", "type": "url",
     "default": "https://generativelanguage.googleapis.com/v1beta", "help": ""},
    {"key": "DEEPSEEK_BASE_URL", "group": "Avançado", "label": "URL base — DeepSeek", "type": "url",
     "default": "https://api.deepseek.com/anthropic", "help": "Endpoint compatível com a Messages API (sem /v1/messages no final)."},
    {"key": "CTI_DATA_DIR", "group": "Servidor local", "label": "Pasta de dados", "type": "text", "default": "",
     "restart": True, "help": "Onde ficam o banco (cti.db) e a base ATT&CK. Vazio = pasta data do projeto. Evite pastas "
                              "sincronizadas (Google Drive, OneDrive, Dropbox): o banco SQLite pode corromper durante a sincronização. "
                              "Ao mudar, copie o arquivo cti.db antigo para a nova pasta se quiser manter o histórico."},
    {"key": "CTI_HOST", "group": "Servidor local", "label": "Endereço", "type": "select", "default": "127.0.0.1",
     "options": [["127.0.0.1", "127.0.0.1 (só este computador)"], ["localhost", "localhost (só este computador)"],
                 ["0.0.0.0", "0.0.0.0 (todas as interfaces: rede local ou contêiner)"]], "restart": True,
     "help": "Para aceitar acesso de outras máquinas use 0.0.0.0 junto com TLS e inclua o nome/IP usado em "
             "'Hosts permitidos'."},
    {"key": "CTI_PORT", "group": "Servidor local", "label": "Porta", "type": "int", "default": "8765", "min": 1024,
     "max": 65535, "restart": True, "help": ""},
    {"key": "CTI_TLS", "group": "Segurança", "label": "HTTPS (TLS)", "type": "select", "default": "off", "restart": True,
     "options": [["off", "Desativado (HTTP)"], ["on", "Ativado (HTTPS)"]],
     "help": "Com HTTPS, os cookies de sessão só trafegam cifrados. Sem certificado informado, é gerado um autoassinado "
             "(o navegador vai avisar na primeira vez; para um certificado confiável localmente, use mkcert)."},
    {"key": "CTI_TLS_CERT", "group": "Segurança", "label": "Certificado (arquivo .pem)", "type": "text", "default": "",
     "restart": True, "help": "Caminho do certificado (cadeia completa). Vazio = autoassinado em <pasta de dados>/tls."},
    {"key": "CTI_TLS_KEY", "group": "Segurança", "label": "Chave privada (arquivo .pem)", "type": "text", "default": "",
     "restart": True, "help": "Caminho da chave privada correspondente ao certificado."},
    {"key": "CTI_ALLOWED_HOSTS", "group": "Segurança", "label": "Hosts permitidos", "type": "list",
     "default": "localhost,127.0.0.1",
     "help": "Nomes ou IPs pelos quais o site pode ser acessado (um por linha). Protege contra DNS rebinding e "
             "requisições de outros sites. Ex.: cti.empresa.local ou 192.168.0.10."},
    {"key": "CTI_SESSION_HOURS", "group": "Segurança", "label": "Duração da sessão (horas)", "type": "int", "default": "12",
     "min": 1, "max": 720, "help": "Depois desse tempo é preciso entrar de novo."},
]
FIELD_BY_KEY = {f["key"]: f for f in FIELDS}

# Valores atuais (strings, como no .env)
ENV: dict = {}
LOCKED: set = set()


def _parse_env(path: Path) -> dict:
    out = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            out[key.strip()] = value.strip().strip('"').strip("'")
    return out


def _int(value: str, default: int, lo: int = None, hi: int = None) -> int:
    try:
        v = int(str(value).strip())
    except ValueError:
        v = default
    if lo is not None:
        v = max(lo, v)
    if hi is not None:
        v = min(hi, v)
    return v


def _split(value: str) -> list:
    return [x.strip() for x in re.split(r"[,\n]", value or "") if x.strip()]


def apply() -> None:
    """Recalcula as constantes do módulo a partir de ENV."""
    g = globals()
    e = ENV
    g["ANTHROPIC_API_KEY"] = e.get("ANTHROPIC_API_KEY", "")
    g["ANTHROPIC_BASE_URL"] = (e.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com").rstrip("/")
    g["OPENAI_API_KEY"] = e.get("OPENAI_API_KEY", "")
    g["GEMINI_API_KEY"] = e.get("GEMINI_API_KEY", "")
    g["OPENAI_BASE_URL"] = (e.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
    g["GEMINI_BASE_URL"] = (e.get("GEMINI_BASE_URL") or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
    g["OPENAI_REASONING"] = e.get("OPENAI_REASONING", "")
    g["DEEPSEEK_API_KEY"] = e.get("DEEPSEEK_API_KEY", "")
    g["ALLOWED_HOSTS"] = [h.lower() for h in _split(e.get("CTI_ALLOWED_HOSTS", "localhost,127.0.0.1"))] or ["localhost", "127.0.0.1"]
    g["SESSION_HOURS"] = _int(e.get("CTI_SESSION_HOURS", "12"), 12, 1, 720)
    g["DEEPSEEK_BASE_URL"] = (e.get("DEEPSEEK_BASE_URL") or "https://api.deepseek.com/anthropic").rstrip("/")
    g["PROVIDER"] = e.get("CTI_PROVIDER") if e.get("CTI_PROVIDER") in PROVIDER_KEYS else "anthropic"
    g["MODEL"] = e.get("CTI_MODEL") or DEFAULT_MODELS[g["PROVIDER"]]
    g["RESEARCH_PROVIDER"] = e.get("CTI_RESEARCH_PROVIDER") if e.get("CTI_RESEARCH_PROVIDER") in PROVIDER_KEYS else g["PROVIDER"]
    rm = e.get("CTI_RESEARCH_MODEL", "")
    if not rm:
        rm = g["MODEL"] if g["RESEARCH_PROVIDER"] == g["PROVIDER"] else DEFAULT_MODELS[g["RESEARCH_PROVIDER"]]
    g["RESEARCH_MODEL"] = rm
    g["CONTEXT_WINDOW"] = _int(e.get("CTI_CONTEXT_WINDOW", "0"), 0, 0)
    g["RESEARCH_CONTEXT_WINDOW"] = _int(e.get("CTI_RESEARCH_CONTEXT_WINDOW", "0"), 0, 0)
    g["TPM"] = {p: _int(e.get(f"CTI_TPM_{p.upper()}", "0"), 0, 0) for p in PROVIDER_KEYS}
    g["WEB_SEARCH_TOOL"] = e.get("CTI_WEB_SEARCH_TOOL") or "web_search_20250305"
    g["WEB_FETCH_TOOL"] = e.get("CTI_WEB_FETCH_TOOL") or "web_fetch_20250910"
    g["MAX_PARALLEL_RESEARCH"] = _int(e.get("CTI_MAX_PARALLEL", "2"), 2, 1, 6)
    g["REPORT_MAX_TOKENS"] = _int(e.get("CTI_REPORT_MAX_TOKENS", "32000"), 32000, 4000, 128000)
    g["ATTACK_DOMAINS"] = _split(e.get("CTI_ATTACK_DOMAINS", "enterprise-attack")) or ["enterprise-attack"]
    g["BLOCKED_DOMAINS"] = _split(e.get("CTI_BLOCKED_DOMAINS", ""))


def load() -> None:
    """Carrega: valores padrão < variáveis de ambiente < arquivo .env."""
    ENV.clear()
    for f in FIELDS:
        ENV[f["key"]] = os.environ.get(f["key"], f["default"])
    ENV.update({k: v for k, v in _parse_env(ENV_PATH).items() if k in FIELD_BY_KEY})
    # Configurações de infraestrutura (endereço, porta, TLS, pasta de dados) definidas pelo ambiente — ex.: Docker —
    # têm prioridade sobre o .env e ficam bloqueadas no site, para não deixar o serviço inacessível.
    LOCKED.clear()
    for f in FIELDS:
        if f.get("restart") and f["key"] in os.environ:
            ENV[f["key"]] = os.environ[f["key"]]
            LOCKED.add(f["key"])
    apply()


CONTEXT_DEFAULTS = {"anthropic": 200_000, "openai": 200_000, "gemini": 1_000_000, "deepseek": 128_000}


def window_for(provider: str, role: str = "report") -> int:
    """Janela de contexto usada nos cálculos: a configurada ou o padrão do provedor."""
    w = (CONTEXT_WINDOW if role == "report" else RESEARCH_CONTEXT_WINDOW) or CONTEXT_DEFAULTS.get(provider, 200_000)
    if role == "research" and provider == "openai":
        w = min(w, 128_000)  # a busca web da OpenAI limita o contexto a 128 mil tokens
    return w


def report_window(provider: str = "") -> int:
    return window_for(provider or PROVIDER, "report")


def research_window(provider: str = "") -> int:
    return window_for(provider or RESEARCH_PROVIDER, "research")


def key_for(provider: str) -> str:
    return ENV.get(PROVIDER_KEYS.get(provider, ""), "")


def missing_keys(providers=None) -> list:
    """Provedores (os padrão, ou os informados) que ainda não têm chave configurada."""
    used = dict.fromkeys(providers or [PROVIDER, RESEARCH_PROVIDER])
    return [p for p in used if not key_for(p)]


def configured_providers() -> list:
    return [p for p in PROVIDER_KEYS if key_for(p)]


def describe_models() -> dict:
    return {"report": f"{PROVIDER}:{MODEL}", "research": f"{RESEARCH_PROVIDER}:{RESEARCH_MODEL}"}


def mask(secret: str) -> str:
    if not secret:
        return ""
    return secret[:7] + "…" + secret[-4:] if len(secret) > 14 else "••••"


def public_settings() -> dict:
    """Valores para exibir no site (a chave da API vai mascarada)."""
    values = {}
    for f in FIELDS:
        v = ENV.get(f["key"], "")
        values[f["key"]] = mask(v) if f["type"] == "secret" else v
    from .providers import MODEL_SUGGESTIONS
    return {"fields": [{**f, "locked": f["key"] in LOCKED} for f in FIELDS], "values": values, "has_api_key": not missing_keys(), "missing_keys": missing_keys(),
            "env_path": str(ENV_PATH), "models": MODEL_SUGGESTIONS, "running_host": HOST, "running_port": PORT}


def validate(updates: dict) -> dict:
    """Valida e normaliza os valores enviados pelo site. Levanta ValueError com mensagem amigável."""
    clean = {}
    for key, raw in updates.items():
        f = FIELD_BY_KEY.get(key)
        if not f or key in LOCKED:
            continue
        v = raw if isinstance(raw, str) else ",".join(raw) if isinstance(raw, list) else str(raw)
        v = v.strip()
        if f["type"] == "secret":
            if not v:  # vazio = manter a chave atual
                continue
            if re.search(r"\s", v):
                raise ValueError(f"{f['label']}: não pode conter espaços ou quebras de linha.")
        elif f["type"] == "list":
            v = ",".join(_split(v))
            if v and not re.fullmatch(r"[A-Za-z0-9.\-/,]+", v):
                raise ValueError(f"{f['label']}: use apenas domínios, ex.: exemplo.com")
        elif "\n" in v or "\r" in v:
            raise ValueError(f"{f['label']}: valor inválido.")
        if f["type"] == "int":
            try:
                n = int(v)
            except ValueError:
                raise ValueError(f"{f['label']}: informe um número inteiro.")
            if not f["min"] <= n <= f["max"]:
                raise ValueError(f"{f['label']}: deve ficar entre {f['min']} e {f['max']}.")
            v = str(n)
        elif f["type"] == "model":
            if v and not re.fullmatch(r"[A-Za-z0-9.\-_:@/]+", v):
                raise ValueError(f"{f['label']}: nome de modelo inválido.")
            if key == "CTI_MODEL" and not v:
                raise ValueError(f"{f['label']}: obrigatório.")
            if v:
                from .providers import guess_provider
                pf = f.get("provider_field")
                prov = updates.get(pf, ENV.get(pf, "")) if pf else ""
                if pf == "CTI_RESEARCH_PROVIDER" and not prov:
                    prov = updates.get("CTI_PROVIDER", ENV.get("CTI_PROVIDER", "anthropic"))
                g = guess_provider(v)
                if prov and g and g != prov:
                    raise ValueError(f"{f['label']}: “{v}” parece ser um modelo de {dict(PROVIDER_OPTIONS)[g]}, "
                                     f"mas o provedor escolhido é {dict(PROVIDER_OPTIONS)[prov]}.")
        elif f["type"] in ("select", "multi"):
            allowed = {o[0] for o in f["options"]}
            items = _split(v) if f["type"] == "multi" else [v]
            if not items or any(i not in allowed for i in items):
                raise ValueError(f"{f['label']}: opção inválida.")
        elif f["type"] == "url":
            if not re.fullmatch(r"https?://[A-Za-z0-9.\-:/_]+", v):
                raise ValueError(f"{f['label']}: URL inválida.")
        clean[key] = v
    return clean


def save(updates: dict) -> dict:
    """Valida, grava no .env (preservando comentários e outras linhas) e aplica. Devolve o que mudou."""
    clean = validate(updates)
    with _lock:
        changed = {k: v for k, v in clean.items() if ENV.get(k, "") != v}
        if not changed:
            return {}
        lines = ENV_PATH.read_text(encoding="utf-8").splitlines() if ENV_PATH.exists() else \
            ["# Configuração do Agente CTI — editável pela página Configurações do site."]
        pending = dict(changed)
        active = _parse_env(ENV_PATH)
        out = []
        for line in lines:
            stripped = line.strip()
            key = stripped.partition("=")[0].strip().lstrip("#").strip() if "=" in stripped else ""
            if key in pending and (not stripped.startswith("#") or key not in active):
                out.append(f"{key}={pending.pop(key)}")
            else:
                out.append(line)
        out += [f"{k}={v}" for k, v in pending.items()]
        ENV_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = ENV_PATH.with_suffix(".tmp")
        tmp.write_text("\n".join(out) + "\n", encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)  # a chave da API fica legível só pelo usuário
        except OSError:
            pass
        tmp.replace(ENV_PATH)
        ENV.update(changed)
        apply()
    return changed


load()

# Valores fixos durante a execução (exigem reiniciar)
HOST = ENV.get("CTI_HOST") or "127.0.0.1"
TLS = (ENV.get("CTI_TLS") or "off").lower() in ("on", "1", "true", "sim")
TLS_CERT = ENV.get("CTI_TLS_CERT", "")
TLS_KEY = ENV.get("CTI_TLS_KEY", "")
PORT = _int(ENV.get("CTI_PORT", "8765"), 8765, 1024, 65535)

DATA_DIR = Path(ENV.get("CTI_DATA_DIR") or os.environ.get("CTI_DATA_DIR") or (BASE_DIR / "data")).expanduser()
ATTACK_DIR = DATA_DIR / "attack"
ATTACK_STIX_URL = os.environ.get(
    "CTI_ATTACK_STIX_URL",
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/{domain}/{domain}.json",
)

# Profundidade da pesquisa: buscas e leituras completas por sub-agente.
DEPTHS = {
    "rapida": {"label": "Rápida", "searches": 4, "fetches": 2, "angles": ["perfil", "ttps"]},
    "padrao": {"label": "Padrão", "searches": 8, "fetches": 5, "angles": ["perfil", "ttps", "infra", "campanhas"]},
    "profunda": {"label": "Profunda", "searches": 14, "fetches": 10, "angles": ["perfil", "ttps", "infra", "campanhas", "deteccao"]},
}
