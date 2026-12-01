"""Relatórios personalizados: o operador escolhe seções/opções e/ou descreve em texto livre o que quer."""
import json
import time
import uuid

from . import config, providers, store
from .export import SECTIONS, TLP, to_markdown

AUDIENCES = {
    "tecnico": "Analistas de CTI e resposta a incidentes: detalhes técnicos completos, TTPs e procedimentos.",
    "executivo": "Diretoria e gestores: linguagem de negócio, risco e impacto, recomendações acionáveis, sem jargão "
                 "desnecessário e sem listas longas de IOCs.",
    "soc": "SOC e engenharia de detecção: foco em comportamentos detectáveis, técnicas ATT&CK, IOCs, ideias de regras "
           "e consultas de hunting.",
    "gestao_risco": "Gestão de riscos e compliance: exposição, probabilidade, impacto, setores afetados e controles.",
}
DETAILS = {"resumido": "resumido (1 a 2 páginas)", "padrao": "padrão", "detalhado": "detalhado e exaustivo"}
LANGS = {"pt-BR": "português do Brasil", "en": "inglês", "es": "espanhol"}

SYSTEM = """Você é um analista sênior de Cyber Threat Intelligence redigindo um relatório sob demanda do operador.
Regras:
- Use SOMENTE os dados da investigação fornecidos (JSON e lista de fontes). Não acrescente fatos de memória.
- Mantenha as referências às fontes no formato [S#] ao lado das afirmações e termine com a seção de fontes citadas
  (ID, título, URL), a menos que o operador peça o contrário.
- Saída em Markdown limpo: títulos (#, ##), listas e tabelas Markdown. Não use HTML nem blocos de código ao redor do documento.
- Se o operador pedir algo que os dados não sustentam, diga explicitamente que a informação não consta na investigação.
- Siga com prioridade as instruções do operador sobre conteúdo, formato, tom e tamanho."""


def options_meta() -> dict:
    return {"sections": SECTIONS, "audiences": {k: v.split(":")[0] for k, v in AUDIENCES.items()},
            "details": DETAILS, "languages": LANGS, "tlp": TLP}


def _clean_opts(o: dict) -> dict:
    keys = {k for k, _ in SECTIONS}
    return {
        "title": str(o.get("title") or "")[:200],
        "author": str(o.get("author") or "")[:120],
        "sections": [s for s in o.get("sections") or [] if s in keys] or [k for k, _ in SECTIONS if k != "perguntas"],
        "audience": o.get("audience") if o.get("audience") in AUDIENCES else "tecnico",
        "detail": o.get("detail") if o.get("detail") in DETAILS else "padrao",
        "language": o.get("language") if o.get("language") in LANGS else "pt-BR",
        "tlp": o.get("tlp") if o.get("tlp") in TLP else "",
        "attack_scope": "pesquisa" if o.get("attack_scope") == "pesquisa" else "todas",
        "defang": bool(o.get("defang", True)),
    }


def generate(inv_id: str, options: dict, instructions: str = "", mode: str = "auto") -> dict:
    """mode: 'modelo' (montagem direta, sem IA e sem custo), 'ia' (redigido pelo modelo) ou 'auto'."""
    rec = store.load(inv_id)
    if not rec.get("report"):
        raise RuntimeError("Esta investigação ainda não tem relatório.")
    opts = _clean_opts(options or {})
    instructions = (instructions or "").strip()[:6000]
    if mode not in ("modelo", "ia"):
        mode = "ia" if (instructions or opts["audience"] != "tecnico" or opts["language"] != "pt-BR") else "modelo"
    if instructions and mode == "modelo":
        mode = "ia"
    ent = rec["report"].get("entity") or {}
    title = opts["title"] or f"Relatório CTI — {ent.get('name') or rec['query']}"
    usage = {}
    from .agent import rec_models
    prov, model = rec_models(rec)["report"]
    if mode == "ia" and config.missing_keys([prov]):
        raise RuntimeError(f"Falta a chave de API de {prov} (Configurações).")
    if mode == "modelo":
        content = to_markdown(rec, opts["sections"], {**opts, "title": title})
    else:
        base = to_markdown(rec, opts["sections"], {**opts, "title": title, "detail": "detalhado"})
        raw = {k: v for k, v in rec["report"].items() if k not in ("attack_tactics", "kill_chain_meta", "source_assessment")}
        srcs = "\n".join(f"{s['id']} | {s['title'][:120]} | {s['url']} | {s.get('reliability', '')}"
                         for s in rec.get("sources") or [] if s.get("used_in_report") or s.get("cited"))
        section_names = ", ".join(lbl for k, lbl in SECTIONS if k in opts["sections"])
        prompt = (
            f"# Pedido do operador\n"
            f"- Título: {title}\n- Público-alvo: {AUDIENCES[opts['audience']]}\n- Nível de detalhe: {DETAILS[opts['detail']]}\n"
            f"- Idioma do relatório: {LANGS[opts['language']]}\n- Classificação: {opts['tlp'] or 'não informada'} "
            f"(se informada, coloque-a no topo e no rodapé)\n- Seções desejadas: {section_names}\n"
            f"- Técnicas ATT&CK: {'somente as observadas na pesquisa' if opts['attack_scope'] == 'pesquisa' else 'todas'}\n"
            f"- IOCs: {'com defang (hxxp, [.])' if opts['defang'] else 'valores originais'}\n"
            + (f"- Autor/assinatura: {opts['author']}\n" if opts["author"] else "")
            + (f"\n## Instruções do operador (prioridade máxima)\n{instructions}\n" if instructions else "")
            + f"\n# Dados da investigação\n## Fontes\n{srcs}\n## Rascunho montado a partir das seções escolhidas\n{base}\n"
            f"## Dados completos (JSON)\n{json.dumps(raw, ensure_ascii=False)[:min(120000, int(config.report_window(prov) * 0.35) * 3)]}\n\n"
            "Escreva agora o relatório final em Markdown.")
        content = providers.chat(prov, model, SYSTEM, [{"role": "user", "content": prompt}],
                                 use_web=False, max_tokens=16000, usage=usage).strip()
        if content.startswith("```"):
            content = content.strip("`").removeprefix("markdown").strip()
        if not content:
            raise RuntimeError("O modelo não retornou conteúdo.")
    rep = {"id": time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6], "inv_id": inv_id,
           "created_at": time.strftime("%Y-%m-%d %H:%M:%S"), "title": title, "options": opts,
           "instructions": instructions, "mode": mode, "content": content, "usage": usage}
    store.save_custom_report(rep)
    return rep
