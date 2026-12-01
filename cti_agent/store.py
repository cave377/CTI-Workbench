"""Banco de dados SQLite do agente (data/cti.db).

Cada investigação é guardada inteira (colunas JSON) e também "explodida" em tabelas consultáveis — fontes, entidades,
técnicas, IOCs e vínculos —, que alimentam a pesquisa no banco antes da web e a página Base de conhecimento.
"""
import json
import re
import sqlite3
import threading
import time
from pathlib import Path

from . import config

_lock = threading.RLock()
_conn = None
_ID_RE = re.compile(r"^[a-z0-9\-]{6,64}$")

JSON_COLS = ["attack_match", "usage", "models", "dossiers", "report", "navigator_layer", "log", "qa", "db_matches"]
SCALAR_COLS = ["query", "entity_type", "depth", "notes", "include_kb", "use_db", "use_web", "created_at", "status", "phase",
               "error", "duration_s"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS investigations (
  id TEXT PRIMARY KEY, query TEXT, entity_type TEXT, depth TEXT, notes TEXT, include_kb INTEGER, use_db INTEGER,
  use_web INTEGER, created_at TEXT, status TEXT, phase TEXT, error TEXT, duration_s INTEGER,
  name TEXT, name_norm TEXT, summary TEXT,
  attack_match TEXT, usage TEXT, models TEXT, dossiers TEXT, report TEXT, navigator_layer TEXT, log TEXT, qa TEXT,
  db_matches TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS sources (
  inv_id TEXT, sid TEXT, url TEXT, url_norm TEXT, title TEXT, domain TEXT, page_age TEXT, fetched INTEGER, cited INTEGER,
  used_in_report INTEGER, type TEXT, reliability TEXT, publisher TEXT, published TEXT, notes TEXT, extra TEXT,
  PRIMARY KEY (inv_id, sid)
);
CREATE INDEX IF NOT EXISTS ix_sources_url ON sources(url_norm);
CREATE TABLE IF NOT EXISTS entities (inv_id TEXT, name TEXT, name_norm TEXT, kind TEXT, role TEXT);
CREATE INDEX IF NOT EXISTS ix_entities_norm ON entities(name_norm);
CREATE TABLE IF NOT EXISTS techniques (inv_id TEXT, technique_id TEXT, tactic TEXT, name TEXT, procedure TEXT, origin TEXT,
  confidence TEXT, source_ids TEXT);
CREATE INDEX IF NOT EXISTS ix_tech ON techniques(technique_id);
CREATE TABLE IF NOT EXISTS iocs (inv_id TEXT, type TEXT, value TEXT, value_norm TEXT, context TEXT, source_ids TEXT);
CREATE INDEX IF NOT EXISTS ix_iocs ON iocs(value_norm);
CREATE TABLE IF NOT EXISTS relations (inv_id TEXT, src TEXT, src_type TEXT, dst TEXT, dst_type TEXT, relation TEXT,
  confidence TEXT, source_ids TEXT);
CREATE TABLE IF NOT EXISTS custom_reports (id TEXT PRIMARY KEY, inv_id TEXT, created_at TEXT, title TEXT, options TEXT,
  instructions TEXT, mode TEXT, content TEXT, usage TEXT);
CREATE INDEX IF NOT EXISTS ix_custom_inv ON custom_reports(inv_id);
"""


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def norm_ioc(v: str) -> str:
    v = (v or "").strip().lower()
    return v.replace("[.]", ".").replace("(.)", ".").replace("hxxp", "http").replace("[@]", "@").replace("[:]", ":")


def db() -> sqlite3.Connection:
    global _conn
    with _lock:
        if _conn is None:
            config.DATA_DIR.mkdir(parents=True, exist_ok=True)
            _conn = sqlite3.connect(config.DATA_DIR / "cti.db", check_same_thread=False, timeout=30)
            _conn.row_factory = sqlite3.Row
            _conn.execute("PRAGMA journal_mode=WAL")
            _conn.execute("PRAGMA foreign_keys=OFF")
            _conn.executescript(SCHEMA)
            _migrate_json()
        return _conn


def _check(inv_id: str) -> None:
    if not _ID_RE.match(inv_id or ""):
        raise KeyError(inv_id)


# ------------------------------------------------------------------------- gravação
def save(record: dict) -> None:
    _check(record["id"])
    rep = record.get("report") or {}
    ent = rep.get("entity") or {}
    name = ent.get("name") or record.get("query") or ""
    row = {c: record.get(c) for c in SCALAR_COLS}
    for c in ("include_kb", "use_db", "use_web"):
        row[c] = int(bool(record.get(c, True)))
    row.update({c: json.dumps(record.get(c), ensure_ascii=False) for c in JSON_COLS})
    row.update({"id": record["id"], "name": name, "name_norm": norm(name), "summary": (ent.get("summary") or "")[:4000],
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S")})
    cols = list(row)
    with _lock:
        c = db()
        with c:
            c.execute(f"INSERT OR REPLACE INTO investigations ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                      [row[k] for k in cols])
            _index_sources(c, record)
            if rep:
                _index_report(c, record)


def _index_sources(c, record):
    from .agent import normalize_url  # import tardio para evitar ciclo
    c.execute("DELETE FROM sources WHERE inv_id=?", (record["id"],))
    rows = []
    for s in record.get("sources") or []:
        extra = {k: s.get(k) for k in ("found_via", "angles", "titles")}
        rows.append((record["id"], s["id"], s["url"], normalize_url(s["url"]), s.get("title"), s.get("domain"), s.get("page_age"),
                     int(bool(s.get("fetched"))), s.get("cited", 0), s.get("used_in_report", 0), s.get("type"),
                     s.get("reliability"), s.get("publisher"), s.get("published"), s.get("notes"), json.dumps(extra)))
    c.executemany("INSERT INTO sources VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)


def _index_report(c, record):
    inv = record["id"]
    rep = record["report"]
    for t in ("entities", "techniques", "iocs", "relations"):
        c.execute(f"DELETE FROM {t} WHERE inv_id=?", (inv,))
    ent = rep.get("entity") or {}
    ents = [(ent.get("name"), ent.get("type") or "outro", "principal")]
    ents += [(a, ent.get("type") or "outro", "alias") for a in ent.get("aliases") or []]
    ents += [(r, "relacionado", "relacionado") for r in ent.get("related_entities") or []]
    ents += [(s.get("name"), s.get("kind") or "malware", "software") for s in rep.get("software") or []]
    for n in (rep.get("relationships") or {}).get("nodes") or []:
        ents.append((n.get("name"), n.get("type") or "outro", "vinculo"))
    if record.get("attack_match"):
        m = record["attack_match"]
        ents += [(m.get("name"), m.get("kind"), "attack")] + [(a, m.get("kind"), "alias") for a in m.get("aliases") or []]
    seen = set()
    rows = []
    for name, kind, role in ents:
        if name and (norm(name), role) not in seen:
            seen.add((norm(name), role))
            rows.append((inv, name, norm(name), kind, role))
    c.executemany("INSERT INTO entities VALUES (?,?,?,?,?)", rows)
    c.executemany("INSERT INTO techniques VALUES (?,?,?,?,?,?,?,?)", [
        (inv, t.get("technique_id"), t.get("tactic"), t.get("name"), t.get("procedure"), t.get("origin"), t.get("confidence"),
         json.dumps(t.get("source_ids") or [])) for t in rep.get("attack_techniques") or []])
    c.executemany("INSERT INTO iocs VALUES (?,?,?,?,?,?)", [
        (inv, i.get("type"), i.get("value"), norm_ioc(i.get("value")), i.get("context"), json.dumps(i.get("source_ids") or []))
        for i in rep.get("iocs") or []])
    g = rep.get("relationships") or {}
    names = {n.get("id"): n for n in g.get("nodes") or []}
    c.executemany("INSERT INTO relations VALUES (?,?,?,?,?,?,?,?)", [
        (inv, names.get(l.get("source"), {}).get("name", l.get("source")), names.get(l.get("source"), {}).get("type"),
         names.get(l.get("target"), {}).get("name", l.get("target")), names.get(l.get("target"), {}).get("type"),
         l.get("relation"), l.get("confidence"), json.dumps(l.get("source_ids") or [])) for l in g.get("links") or []])


# -------------------------------------------------------------------------- leitura
def _row_to_record(r) -> dict:
    rec = {c: r[c] for c in SCALAR_COLS}
    rec["id"] = r["id"]
    for c in ("include_kb", "use_db", "use_web"):
        rec[c] = bool(r[c]) if r[c] is not None else True
    for c in JSON_COLS:
        rec[c] = json.loads(r[c]) if r[c] else None
    rec["log"] = rec["log"] or []
    rec["qa"] = rec["qa"] or []
    rec["dossiers"] = rec["dossiers"] or {}
    rec["usage"] = rec["usage"] or {}
    return rec


def load(inv_id: str) -> dict:
    _check(inv_id)
    with _lock:
        c = db()
        r = c.execute("SELECT * FROM investigations WHERE id=?", (inv_id,)).fetchone()
        if not r:
            raise KeyError(inv_id)
        rec = _row_to_record(r)
        rec["sources"] = []
        for s in c.execute("SELECT * FROM sources WHERE inv_id=? ORDER BY CAST(SUBSTR(sid,2) AS INTEGER)", (inv_id,)):
            d = {"id": s["sid"], "url": s["url"], "title": s["title"], "domain": s["domain"], "page_age": s["page_age"],
                 "fetched": bool(s["fetched"]), "cited": s["cited"], "used_in_report": s["used_in_report"]}
            for k in ("type", "reliability", "publisher", "published", "notes"):
                if s[k]:
                    d[k] = s[k]
            d.update({k: v for k, v in json.loads(s["extra"] or "{}").items() if v is not None})
            for k in ("found_via", "angles", "titles"):
                if not isinstance(d.get(k), list):
                    d[k] = []
            rec["sources"].append(d)
        rec["custom_reports"] = list_custom_reports(inv_id)
    return rec


def delete(inv_id: str) -> None:
    _check(inv_id)
    with _lock:
        c = db()
        with c:
            for t in ("investigations", "sources", "entities", "techniques", "iocs", "relations", "custom_reports"):
                c.execute(f"DELETE FROM {t} WHERE {'id' if t == 'investigations' else 'inv_id'}=?", (inv_id,))


def list_all() -> list:
    with _lock:
        c = db()
        rows = c.execute("""SELECT i.id, i.query, i.status, i.created_at, i.depth, i.name, i.entity_type, i.use_web,
              (SELECT COUNT(*) FROM techniques t WHERE t.inv_id=i.id) AS techniques,
              (SELECT COUNT(*) FROM sources s WHERE s.inv_id=i.id AND (s.used_in_report>0 OR s.cited>0 OR s.fetched=1)) AS sources
              FROM investigations i ORDER BY i.created_at DESC""").fetchall()
    return [dict(r) for r in rows]


# ----------------------------------------------------------------- base de conhecimento
def find_prior(terms: list, exclude: str = "", limit: int = 5) -> list:
    """Investigações concluídas que tratam dos termos (nome, aliases, software, vínculos ou IOC)."""
    norms = [n for n in {norm(t) for t in terms if t} if len(n) >= 3]
    iocs = [norm_ioc(t) for t in terms if t and ("." in t or len(t) >= 32)]
    if not norms and not iocs:
        return []
    with _lock:
        c = db()
        hits: dict = {}
        if norms:
            q = ",".join("?" * len(norms))
            for r in c.execute(f"""SELECT e.inv_id, e.role FROM entities e JOIN investigations i ON i.id=e.inv_id
                                   WHERE e.name_norm IN ({q}) AND i.status='done' AND e.inv_id<>?""", norms + [exclude]):
                score = 3 if r["role"] in ("principal", "alias", "attack") else 1
                hits[r["inv_id"]] = max(hits.get(r["inv_id"], 0), score)
            for r in c.execute(f"SELECT id FROM investigations WHERE name_norm IN ({q}) AND status='done' AND id<>?", norms + [exclude]):
                hits[r["id"]] = 3
        if iocs:
            q = ",".join("?" * len(iocs))
            for r in c.execute(f"SELECT DISTINCT inv_id FROM iocs WHERE value_norm IN ({q}) AND inv_id<>?", iocs + [exclude]):
                hits.setdefault(r["inv_id"], 2)
        if not hits:
            return []
        q = ",".join("?" * len(hits))
        rows = c.execute(f"SELECT id, name, created_at FROM investigations WHERE id IN ({q})", list(hits)).fetchall()
    out = [{"id": r["id"], "name": r["name"], "created_at": r["created_at"], "score": hits[r["id"]]} for r in rows]
    out.sort(key=lambda x: (x["score"], x["created_at"]), reverse=True)
    return out[:limit]


def kb_search(q: str, limit: int = 50) -> dict:
    """Busca livre em tudo o que já foi pesquisado."""
    q = (q or "").strip()
    if len(q) < 2:
        return {"investigations": [], "entities": [], "iocs": [], "techniques": [], "sources": [], "relations": []}
    like = f"%{q.lower()}%"
    n = f"%{norm(q)}%"
    with _lock:
        c = db()
        names = {r["id"]: r["name"] for r in c.execute("SELECT id, name FROM investigations")}

        def rows(sql, args):
            return [dict(r) for r in c.execute(sql, args).fetchall()]
        res = {
            "investigations": rows("""SELECT id, name, query, created_at, status FROM investigations
                                      WHERE name_norm LIKE ? OR LOWER(query) LIKE ? OR LOWER(summary) LIKE ?
                                      ORDER BY created_at DESC LIMIT ?""", (n, like, like, limit)),
            "entities": rows("""SELECT name, kind, role, inv_id FROM entities WHERE name_norm LIKE ?
                                GROUP BY name_norm, inv_id LIMIT ?""", (n, limit)),
            "iocs": rows("""SELECT type, value, context, inv_id FROM iocs WHERE value_norm LIKE ? OR LOWER(context) LIKE ?
                            LIMIT ?""", (f"%{norm_ioc(q)}%", like, limit)),
            "techniques": rows("""SELECT technique_id, name, tactic, procedure, origin, inv_id FROM techniques
                                  WHERE LOWER(technique_id) LIKE ? OR LOWER(name) LIKE ? OR LOWER(procedure) LIKE ?
                                  LIMIT ?""", (like, like, like, limit)),
            "sources": rows("""SELECT sid, title, url, domain, reliability, inv_id FROM sources
                               WHERE (LOWER(title) LIKE ? OR LOWER(url) LIKE ?) AND (used_in_report>0 OR cited>0 OR fetched=1)
                               LIMIT ?""", (like, like, limit)),
            "relations": rows("""SELECT src, src_type, relation, dst, dst_type, inv_id FROM relations
                                 WHERE LOWER(src) LIKE ? OR LOWER(dst) LIKE ? OR LOWER(relation) LIKE ? LIMIT ?""",
                              (like, like, like, limit)),
        }
    for k, lst in res.items():
        for r in lst:
            if "inv_id" in r:
                r["inv_name"] = names.get(r["inv_id"], "")
    return res


def kb_stats() -> dict:
    with _lock:
        c = db()
        one = lambda sql: c.execute(sql).fetchone()[0]  # noqa: E731
        return {"investigations": one("SELECT COUNT(*) FROM investigations WHERE status='done'"),
                "entities": one("SELECT COUNT(DISTINCT name_norm) FROM entities"),
                "iocs": one("SELECT COUNT(DISTINCT value_norm) FROM iocs"),
                "techniques": one("SELECT COUNT(DISTINCT technique_id) FROM techniques"),
                "sources": one("SELECT COUNT(DISTINCT url_norm) FROM sources WHERE used_in_report>0 OR cited>0 OR fetched=1"),
                "relations": one("SELECT COUNT(*) FROM relations")}


# ------------------------------------------------------------ relatórios personalizados
def save_custom_report(rep: dict) -> None:
    with _lock:
        c = db()
        with c:
            c.execute("INSERT OR REPLACE INTO custom_reports VALUES (?,?,?,?,?,?,?,?,?)",
                      (rep["id"], rep["inv_id"], rep["created_at"], rep["title"], json.dumps(rep.get("options") or {}),
                       rep.get("instructions", ""), rep.get("mode", ""), rep["content"], json.dumps(rep.get("usage") or {})))


def list_custom_reports(inv_id: str) -> list:
    with _lock:
        rows = db().execute("SELECT * FROM custom_reports WHERE inv_id=? ORDER BY created_at DESC", (inv_id,)).fetchall()
    return [{"id": r["id"], "inv_id": r["inv_id"], "created_at": r["created_at"], "title": r["title"],
             "options": json.loads(r["options"] or "{}"), "instructions": r["instructions"], "mode": r["mode"],
             "content": r["content"], "usage": json.loads(r["usage"] or "{}")} for r in rows]


def get_custom_report(rid: str) -> dict:
    with _lock:
        r = db().execute("SELECT * FROM custom_reports WHERE id=?", (rid,)).fetchone()
    if not r:
        raise KeyError(rid)
    return {"id": r["id"], "inv_id": r["inv_id"], "created_at": r["created_at"], "title": r["title"],
            "options": json.loads(r["options"] or "{}"), "instructions": r["instructions"], "mode": r["mode"],
            "content": r["content"]}


def delete_custom_report(rid: str) -> None:
    with _lock:
        c = db()
        with c:
            c.execute("DELETE FROM custom_reports WHERE id=?", (rid,))


# ------------------------------------------------------------------------- migração
def _migrate_json():
    """Importa investigações da versão anterior (arquivos JSON) uma única vez."""
    folder = config.DATA_DIR / "investigations"
    if not folder.is_dir():
        return
    files = list(folder.glob("*.json"))
    if not files:
        return
    imported = 0
    for p in files:
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
            if _conn.execute("SELECT 1 FROM investigations WHERE id=?", (rec.get("id"),)).fetchone():
                continue
            if rec.get("status") == "running":
                rec["status"], rec["error"] = "error", "Interrompida (servidor reiniciado)."
            rec.setdefault("use_db", False)
            rec.setdefault("use_web", True)
            save(rec)
            imported += 1
        except Exception as e:  # noqa: BLE001
            print(f"  Não foi possível migrar {p.name}: {e}")
    backup = config.DATA_DIR / "investigations_json_migrados"
    try:
        folder.rename(backup)
    except OSError:
        pass
    if imported:
        print(f"  {imported} investigação(ões) migrada(s) para o banco SQLite (originais em {backup.name}/).")


def mark_interrupted() -> None:
    """No início do servidor, investigações que estavam rodando viram erro (o processo foi encerrado)."""
    with _lock:
        c = db()
        with c:
            c.execute("UPDATE investigations SET status='error', error='Interrompida: o servidor foi encerrado durante a execução.' "
                      "WHERE status='running'")
