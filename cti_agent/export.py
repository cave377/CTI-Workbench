"""Montagem de relatórios em Markdown (completo ou personalizado por seções) e CSV de IOCs."""
import csv
import io

from .frameworks import DIAMOND_VERTICES, KILL_CHAIN

KC = {p["id"]: p for p in KILL_CHAIN}
CONF = {"alta": "alta", "media": "média", "baixa": "baixa"}

SECTIONS = [
    ("resumo", "Resumo executivo"), ("conclusoes", "Principais conclusões"), ("perfil", "Perfil e atribuição"),
    ("killchain", "Cyber Kill Chain"), ("diamond", "Diamond Model"), ("attack", "MITRE ATT&CK"),
    ("vinculos", "Matriz de vínculos"), ("software", "Malware e ferramentas"), ("iocs", "Indicadores (IOCs)"),
    ("cves", "Vulnerabilidades exploradas"), ("timeline", "Linha do tempo"), ("recomendacoes", "Recomendações"),
    ("divergencias", "Divergências entre fontes"), ("lacunas", "Lacunas de inteligência"), ("fontes", "Fontes"),
    ("perguntas", "Perguntas ao agente"),
]
ALL_SECTIONS = [k for k, _ in SECTIONS if k != "perguntas"]
TLP = ["", "TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]


def _refs(ids):
    return f" [{', '.join(ids)}]" if ids else ""


def defang(v: str, kind: str = "url") -> str:
    if kind not in ("dominio", "ip", "url", "email"):
        return v or ""
    return (v or "").replace("http", "hxxp").replace(".", "[.]").replace("@", "[@]")


def _cell(s) -> str:
    return str(s or "").replace("|", "/").replace("\n", " ")


def to_markdown(rec: dict, sections=None, opts: dict = None) -> str:
    """Relatório em Markdown. sections=None → completo. opts: title, tlp, detail, attack_scope, defang, author."""
    opts = opts or {}
    sec = set(sections or ALL_SECTIONS + (["perguntas"] if rec.get("qa") else []))
    detail = opts.get("detail", "padrao")
    brief = detail == "resumido"
    rep = rec.get("report") or {}
    ent = rep.get("entity") or {}
    title = opts.get("title") or f"Relatório CTI — {ent.get('name') or rec['query']}"
    out = []
    if opts.get("tlp"):
        out += [f"**{opts['tlp']}**", ""]
    out += [f"# {title}", "",
            f"*Investigação de {rec.get('created_at')} · consulta: \"{rec['query']}\""
            + (f" · elaborado por {opts['author']}" if opts.get("author") else "") + "*", ""]

    if "resumo" in sec:
        out += ["## Resumo executivo", "", ent.get("summary", ""), ""]
    if "perfil" in sec:
        meta = [("Tipo", ent.get("type")), ("Aliases", ", ".join(ent.get("aliases") or [])),
                ("Motivação", ent.get("motivation")), ("Origem suspeita", ent.get("suspected_origin")),
                ("Atividade", f"{ent.get('first_seen') or '?'} → {ent.get('last_seen') or '?'}"),
                ("Confiança na atribuição", CONF.get(ent.get("attribution_confidence"), ent.get("attribution_confidence"))),
                ("Notas de atribuição", ent.get("attribution_notes")),
                ("Entidades relacionadas", ", ".join(ent.get("related_entities") or []))]
        out += ["## Perfil e atribuição", ""] + [f"- **{k}:** {v}" for k, v in meta if v and v != "? → ?"] + [""]
        if rec.get("attack_match"):
            m = rec["attack_match"]
            out += [f"Correspondência MITRE ATT&CK: [{m['name']} ({m['id']})]({m['url']})", ""]
    if "conclusoes" in sec:
        items = rep.get("key_findings") or []
        out += ["## Principais conclusões", ""] + [f"- {f['text']}{_refs(f.get('source_ids'))}" for f in (items[:5] if brief else items)] + [""]

    if "killchain" in sec:
        out += ["## Cyber Kill Chain", ""]
        for p in rep.get("kill_chain") or []:
            if brief and not p["findings"]:
                continue
            out.append(f"### {KC[p['phase']]['label']}")
            if not p["findings"]:
                out.append("_Sem evidências nas fontes._")
            for f in p["findings"]:
                c = f" (confiança {CONF.get(f.get('confidence'), '')})" if f.get("confidence") and not brief else ""
                out.append(f"- {f['text']}{c}{_refs(f.get('source_ids'))}")
            out.append("")

    if "diamond" in sec:
        d = rep.get("diamond") or {}
        out += ["## Diamond Model", ""]
        for v in DIAMOND_VERTICES:
            vx = d.get(v["id"]) or {}
            out += [f"### {v['label']}", vx.get("summary", "")]
            if not brief:
                out += [f"- {i['text']}{_refs(i.get('source_ids'))}" for i in vx.get("items") or []]
            out.append("")
        if d.get("socio_political"):
            out += [f"**Eixo sociopolítico:** {d['socio_political']}", ""]
        if d.get("technology"):
            out += [f"**Eixo tecnológico:** {d['technology']}", ""]
        if d.get("meta") and not brief:
            out += ["**Meta-atributos:**"] + [f"- {k}: {v}" for k, v in d["meta"].items() if v] + [""]

    if "attack" in sec:
        techs = [t for t in rep.get("attack_techniques") or [] if t.get("valid") is not False]
        if opts.get("attack_scope") == "pesquisa":
            techs = [t for t in techs if t.get("origin") == "pesquisa"]
        out += ["## MITRE ATT&CK", ""]
        if brief:
            out += ["| Tática | Técnica |", "|---|---|"] + [f"| {t['tactic']} | {t['technique_id']} {t.get('name', '')} |" for t in techs]
        else:
            out += ["| Tática | Técnica | Procedimento | Origem | Fontes |", "|---|---|---|---|---|"]
            out += [f"| {t['tactic']} | {t['technique_id']} {t.get('name', '')} | {_cell(t.get('procedure'))} | "
                    f"{'pesquisa' if t.get('origin') == 'pesquisa' else 'base ATT&CK'} | {', '.join(t.get('source_ids', []))} |"
                    for t in techs]
        out.append("")

    if "vinculos" in sec:
        g = rep.get("relationships") or {}
        nodes = {n["id"]: n for n in g.get("nodes") or []}
        links = g.get("links") or []
        if links:
            out += ["## Matriz de vínculos", "", "| Origem | Relação | Destino | Confiança | Fontes |", "|---|---|---|---|---|"]
            out += [f"| {_cell(nodes.get(l['source'], {}).get('name'))} ({nodes.get(l['source'], {}).get('type', '')}) | {_cell(l['relation'])} | "
                    f"{_cell(nodes.get(l['target'], {}).get('name'))} ({nodes.get(l['target'], {}).get('type', '')}) | "
                    f"{CONF.get(l.get('confidence'), '')} | {', '.join(l.get('source_ids') or [])} |" for l in links]
            out.append("")
            ordered = list(nodes.values())[:14]
            if 2 < len(ordered) and not brief:
                out += ["Matriz (linha → coluna):", "", "| | " + " | ".join(_cell(n["name"])[:18] for n in ordered) + " |",
                        "|---|" + "---|" * len(ordered)]
                for a in ordered:
                    row = []
                    for b in ordered:
                        rels = [l["relation"] for l in links if l["source"] == a["id"] and l["target"] == b["id"]]
                        row.append(_cell(", ".join(rels)) or ("—" if a is b else ""))
                    out.append(f"| **{_cell(a['name'])[:24]}** | " + " | ".join(row) + " |")
                out.append("")

    if "software" in sec and rep.get("software"):
        out += ["## Malware e ferramentas", ""] + [f"- **{s['name']}** ({s['kind']}): {s.get('description', '')}{_refs(s.get('source_ids'))}"
                                                  for s in rep["software"]] + [""]
    if "cves" in sec and rep.get("cves"):
        out += ["## Vulnerabilidades exploradas", ""] + [f"- **{c['id']}**: {c.get('description', '')}{_refs(c.get('source_ids'))}"
                                                         for c in rep["cves"]] + [""]
    if "iocs" in sec and rep.get("iocs"):
        df = opts.get("defang", True)
        out += ["## Indicadores" + (" (com defang)" if df else ""), "", "| Tipo | Valor | Contexto | Fontes |", "|---|---|---|---|"]
        out += [f"| {i['type']} | `{defang(i['value'], i['type']) if df else i['value']}` | {_cell(i.get('context'))} | {', '.join(i.get('source_ids', []))} |"
                for i in rep["iocs"]] + [""]
    if "timeline" in sec and rep.get("timeline"):
        out += ["## Linha do tempo", ""] + [f"- **{t['date']}** — {t['event']}{_refs(t.get('source_ids'))}"
                                            for t in sorted(rep["timeline"], key=lambda x: x.get("date", ""))] + [""]
    if "recomendacoes" in sec and rep.get("recommendations"):
        out += ["## Recomendações", ""] + [f"- [{r.get('category', '')}] {r['text']}" + (f" ({', '.join(r.get('related_techniques') or [])})" if r.get("related_techniques") else "")
                                           for r in rep["recommendations"]] + [""]
    if "divergencias" in sec and rep.get("conflicts"):
        out += ["## Divergências entre fontes", ""] + [f"- {c['text']}{_refs(c.get('source_ids'))}" for c in rep["conflicts"]] + [""]
    if "lacunas" in sec and rep.get("intelligence_gaps"):
        out += ["## Lacunas de inteligência", ""] + [f"- {g}" for g in rep["intelligence_gaps"]] + [""]
    if "perguntas" in sec and rec.get("qa"):
        out += ["## Perguntas ao agente", ""]
        for qa in rec["qa"]:
            out += [f"**P ({qa['ts']}):** {qa['question']}", "", qa["answer"], ""]
    if "fontes" in sec:
        out += ["## Fontes", "", "| ID | Título | Publicador | Data | Confiab. |", "|---|---|---|---|---|"]
        for s in rec.get("sources") or []:
            if not (s.get("used_in_report") or (not brief and (s.get("cited") or s.get("fetched")))):
                continue
            out.append(f"| {s['id']} | [{_cell(s['title'])[:100]}]({s['url']}) | {s.get('publisher') or s.get('domain')} | "
                       f"{s.get('published') or s.get('page_age') or ''} | {s.get('reliability', '')} |")
    return "\n".join(out).strip() + "\n"


def iocs_csv(rec: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["tipo", "valor", "contexto", "fontes", "urls_fontes"])
    by_id = {s["id"]: s["url"] for s in rec.get("sources") or []}
    for i in (rec.get("report") or {}).get("iocs") or []:
        ids = i.get("source_ids", [])
        w.writerow([i["type"], i["value"], i.get("context", ""), " ".join(ids), " ".join(by_id.get(x, "") for x in ids)])
    return buf.getvalue()
