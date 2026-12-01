"""Base local do MITRE ATT&CK (STIX 2.1 oficial) para validar técnicas e enriquecer o relatório."""
import json
import re
import threading
import time
import urllib.request
from pathlib import Path
from typing import Callable, Optional

from . import config

INDEX_VERSION = 2
MAX_AGE_DAYS = 30

FALLBACK_TACTICS = [
    ("reconnaissance", "TA0043", "Reconnaissance"), ("resource-development", "TA0042", "Resource Development"),
    ("initial-access", "TA0001", "Initial Access"), ("execution", "TA0002", "Execution"),
    ("persistence", "TA0003", "Persistence"), ("privilege-escalation", "TA0004", "Privilege Escalation"),
    ("defense-evasion", "TA0005", "Defense Evasion"), ("credential-access", "TA0006", "Credential Access"),
    ("discovery", "TA0007", "Discovery"), ("lateral-movement", "TA0008", "Lateral Movement"),
    ("collection", "TA0009", "Collection"), ("command-and-control", "TA0011", "Command and Control"),
    ("exfiltration", "TA0010", "Exfiltration"), ("impact", "TA0040", "Impact"),
]

_CITATION_RE = re.compile(r"\(Citation:[^)]*\)")
_MDLINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")


def clean_text(text: str) -> str:
    text = _CITATION_RE.sub("", text or "")
    text = _MDLINK_RE.sub(r"\1", text)
    return re.sub(r"\s+", " ", text).strip()


def norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _ext_id(obj: dict) -> tuple:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack") and ref.get("external_id"):
            return ref["external_id"], ref.get("url", "")
    return "", ""


class AttackKB:
    def __init__(self, data_dir: Path = config.ATTACK_DIR, domains=None):
        self.dir = Path(data_dir)
        self._domains = domains
        self.lock = threading.Lock()
        self.index: Optional[dict] = None
        self.error = ""

    @property
    def domains(self) -> list:
        return self._domains or config.ATTACK_DOMAINS

    # ------------------------------------------------------------------ carga
    @property
    def index_path(self) -> Path:
        return self.dir / "attack_index.json"

    def status(self) -> dict:
        if not self.index:
            return {"loaded": False, "error": self.error}
        ix = self.index
        return {"loaded": True, "version": ix.get("version"), "built_at": ix.get("built_at"),
                "domains": ix.get("domains"), "techniques": len(ix["techniques"]),
                "entities": len(ix["entities"]), "error": self.error}

    def ensure_loaded(self, log: Callable[[str], None] = print, force_update: bool = False) -> bool:
        with self.lock:
            if self.index and not force_update:
                return True
            self.dir.mkdir(parents=True, exist_ok=True)
            if not force_update and self.index_path.exists():
                try:
                    ix = json.loads(self.index_path.read_text(encoding="utf-8"))
                    if ix.get("index_version") == INDEX_VERSION and set(ix.get("domains", [])) == set(self.domains):
                        self.index = ix
                        if time.time() - ix.get("built_ts", 0) < MAX_AGE_DAYS * 86400:
                            return True
                        log("Base ATT&CK com mais de 30 dias; tentando atualizar…")
                except Exception as e:  # índice corrompido → reconstruir
                    log(f"Índice ATT&CK inválido ({e}); reconstruindo…")
            bundles = []
            for domain in self.domains:
                path = self.dir / f"{domain}.json"
                if force_update or not path.exists() or time.time() - path.stat().st_mtime > MAX_AGE_DAYS * 86400:
                    url = config.ATTACK_STIX_URL.format(domain=domain)
                    log(f"Baixando dados STIX do ATT&CK ({domain})…")
                    try:
                        tmp = path.with_suffix(".tmp")
                        with urllib.request.urlopen(url, timeout=180) as r, open(tmp, "wb") as f:
                            while chunk := r.read(1 << 20):
                                f.write(chunk)
                        tmp.replace(path)
                    except Exception as e:
                        self.error = f"Falha ao baixar {domain}: {e}"
                        log(self.error)
                        if not path.exists():
                            continue
                try:
                    bundles.append((domain, json.loads(path.read_text(encoding="utf-8"))))
                except Exception as e:
                    self.error = f"Falha ao ler {path.name}: {e}"
                    log(self.error)
            if not bundles:
                return self.index is not None
            self.index = self._build(bundles)
            self.index_path.write_text(json.dumps(self.index), encoding="utf-8")
            self.error = ""
            log(f"Base ATT&CK pronta: {len(self.index['techniques'])} técnicas, {len(self.index['entities'])} grupos/softwares/campanhas.")
            return True

    def _build(self, bundles) -> dict:
        techniques, tactics, entities, version = {}, {}, {}, ""
        tactic_order = []
        by_stix: dict = {}
        relationships = []
        for domain, bundle in bundles:
            objs = bundle.get("objects", [])
            for o in objs:
                if o.get("revoked") or o.get("x_mitre_deprecated"):
                    continue
                t = o.get("type")
                if t == "relationship":
                    if o.get("relationship_type") == "uses":
                        relationships.append(o)
                    continue
                eid, url = _ext_id(o)
                if t == "attack-pattern" and eid:
                    tech = {"id": eid, "name": o.get("name", ""), "url": url, "domain": domain,
                            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
                            "is_sub": bool(o.get("x_mitre_is_subtechnique")),
                            "description": clean_text(o.get("description", ""))[:400]}
                    techniques[eid] = tech
                    by_stix[o["id"]] = ("technique", eid)
                elif t == "x-mitre-tactic" and eid:
                    tactics[o.get("x_mitre_shortname")] = {"id": eid, "name": o.get("name"), "shortname": o.get("x_mitre_shortname")}
                elif t == "x-mitre-matrix" and domain == bundles[0][0]:
                    by_stix.setdefault("_matrix", o.get("tactic_refs", []))
                elif t in ("intrusion-set", "malware", "tool", "campaign") and eid:
                    kind = {"intrusion-set": "grupo", "malware": "malware", "tool": "ferramenta", "campaign": "campanha"}[t]
                    aliases = list(dict.fromkeys(o.get("aliases", []) + o.get("x_mitre_aliases", [])))
                    entities[eid] = {"id": eid, "name": o.get("name", ""), "kind": kind, "url": url, "domain": domain,
                                     "aliases": [a for a in aliases if a != o.get("name")],
                                     "description": clean_text(o.get("description", ""))[:1500],
                                     "first_seen": o.get("first_seen", ""), "last_seen": o.get("last_seen", ""),
                                     "techniques": [], "software": [], "used_by": []}
                    by_stix[o["id"]] = ("entity", eid)
                elif t == "x-mitre-collection":
                    version = o.get("x_mitre_version", version)
            # ordem das táticas pela matriz
            for o in objs:
                if o.get("type") == "x-mitre-tactic":
                    by_stix[o["id"]] = ("tactic", o.get("x_mitre_shortname"))
        for ref in by_stix.get("_matrix", []):
            kind = by_stix.get(ref)
            if kind and kind[0] == "tactic":
                tactic_order.append(kind[1])
        for rel in relationships:
            src, tgt = by_stix.get(rel.get("source_ref")), by_stix.get(rel.get("target_ref"))
            if not src or not tgt or src[0] != "entity":
                continue
            ent = entities[src[1]]
            if tgt[0] == "technique":
                ent["techniques"].append({"id": tgt[1], "procedure": clean_text(rel.get("description", ""))[:500]})
            elif tgt[0] == "entity":
                ent["software"].append(tgt[1])
                entities[tgt[1]]["used_by"].append(src[1])
        if not tactic_order:
            tactic_order = [t[0] for t in FALLBACK_TACTICS]
        ordered = [tactics.get(s) or {"id": "", "name": s, "shortname": s} for s in tactic_order]
        # táticas de outros domínios que não estão na matriz principal
        ordered += [v for k, v in tactics.items() if k not in tactic_order]
        names = {}
        for eid, e in entities.items():
            for n in [e["name"]] + e["aliases"]:
                if norm(n):
                    names.setdefault(norm(n), []).append(eid)
        return {"index_version": INDEX_VERSION, "version": version, "domains": [b[0] for b in bundles],
                "built_at": time.strftime("%Y-%m-%d %H:%M"), "built_ts": time.time(),
                "techniques": techniques, "tactics": ordered, "entities": entities, "names": names}

    # --------------------------------------------------------------- consultas
    def tactics(self) -> list:
        if self.index:
            return self.index["tactics"]
        return [{"id": i, "name": n, "shortname": s} for s, i, n in FALLBACK_TACTICS]

    def technique(self, tid: str) -> Optional[dict]:
        if not self.index:
            return None
        return self.index["techniques"].get((tid or "").strip().upper())

    def search(self, query: str, limit: int = 8) -> list:
        """Busca grupos/softwares/campanhas por nome ou alias."""
        if not self.index or not query.strip():
            return []
        q = norm(query)
        exact, partial = [], []
        for name, ids in self.index["names"].items():
            if name == q:
                exact.extend(ids)
            elif len(q) >= 3 and (q in name or (len(name) >= 4 and name in q)):
                partial.extend(ids)
        seen, out = set(), []
        for eid in exact + partial:
            if eid in seen:
                continue
            seen.add(eid)
            e = self.index["entities"][eid]
            out.append({"id": eid, "name": e["name"], "kind": e["kind"], "aliases": e["aliases"][:8], "url": e["url"],
                        "exact": eid in exact})
            if len(out) >= limit:
                break
        return out

    def profile(self, eid: str) -> Optional[dict]:
        if not self.index or eid not in self.index["entities"]:
            return None
        e = dict(self.index["entities"][eid])
        techs = []
        for t in e["techniques"]:
            info = self.technique(t["id"])
            if info:
                techs.append({"id": t["id"], "name": info["name"], "tactics": info["tactics"], "procedure": t["procedure"]})
        e["techniques"] = techs
        ents = self.index["entities"]
        e["software"] = [{"id": s, "name": ents[s]["name"], "kind": ents[s]["kind"]} for s in dict.fromkeys(e["software"]) if s in ents]
        e["used_by"] = [{"id": s, "name": ents[s]["name"], "kind": ents[s]["kind"]} for s in dict.fromkeys(e["used_by"]) if s in ents]
        return e

    def full_name(self, tid: str) -> str:
        """Nome no formato 'Técnica: Subtécnica'."""
        t = self.technique(tid)
        if not t:
            return ""
        if t["is_sub"] and "." in t["id"]:
            parent = self.technique(t["id"].split(".")[0])
            if parent:
                return f"{parent['name']}: {t['name']}"
        return t["name"]


KB = AttackKB()
