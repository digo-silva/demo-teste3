#!/usr/bin/env python3
"""
validate_ai.py - Valida os arquivos da etapa 3 (pasta <execucao>/ai/) contra o formato fixo da skill.

Garante que qualquer IA (Claude, Devin, Copilot, GPT, Gemini...) entregue os dados no MESMO formato,
para que o build_report.py gere sempre a mesma pagina.

Uso:
  python3 validate_ai.py <pasta-da-execucao>     # sai com codigo 1 se houver erro
"""
import json
import os
import sys

SEVS = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
CATS = {"Exposição pública", "Identidade e acesso", "Criptografia em repouso", "Criptografia em trânsito",
        "Criptografia pós-quântica", "Versões e EOL", "Vulnerabilidades (CVE)", "Recursos ociosos",
        "Disponibilidade e backup", "Logs e monitoramento", "Detecção de ameaças", "Configuração", "Well-Architected"}
ALLOWED = {"ai_annotations.json", "ai_findings.json", "attack_paths.json", "ai_versions.json", "executive_summary.md"}


def validate(run_dir):
    ai = os.path.join(run_dir, "ai")
    errs, warns = [], []
    if not os.path.isdir(ai):
        return [], ["pasta ai/ não existe (etapa 3 não executada) — o relatório sai sem análise de IA"]
    ids = set()
    try:
        _F = json.load(open(os.path.join(run_dir, "findings.json")))
        ids = {f["id"] for f in _F} | {f["legacy_id"] for f in _F if f.get("legacy_id")}  # v5: aceita id antigo (v4)
    except Exception:  # noqa
        warns.append("findings.json não encontrado; ids das anotações não serão conferidos")
    for name in os.listdir(ai):
        if name not in ALLOWED:
            errs.append(f"arquivo inesperado em ai/: {name} (permitidos: {', '.join(sorted(ALLOWED))}). "
                        "NÃO gere HTML/relatório próprio — a página é sempre feita pelo build_report.py")

    def load(name, typ):
        p = os.path.join(ai, name)
        if not os.path.exists(p):
            return None
        try:
            d = json.load(open(p, encoding="utf-8"))
        except ValueError as e:
            errs.append(f"{name}: JSON inválido ({e})")
            return None
        if not isinstance(d, typ):
            errs.append(f"{name}: deve ser {'um objeto {}' if typ is dict else 'uma lista []'}")
            return None
        return d

    a = load("ai_annotations.json", dict)
    for k, v in (a or {}).items():
        if ids and k not in ids:
            errs.append(f"ai_annotations.json: id '{k}' não existe em findings.json")
        if not isinstance(v, dict):
            errs.append(f"ai_annotations.json[{k}]: deve ser objeto")
            continue
        if "severity" in v and v["severity"] not in SEVS:
            errs.append(f"ai_annotations.json[{k}].severity inválida: {v['severity']} (use {sorted(SEVS)})")
        if "priority" in v and not isinstance(v["priority"], int):
            errs.append(f"ai_annotations.json[{k}].priority deve ser inteiro")
        extra = set(v) - {"severity", "priority", "note", "false_positive"}
        if extra:
            warns.append(f"ai_annotations.json[{k}]: campos ignorados {sorted(extra)}")

    for i, f in enumerate(load("ai_findings.json", list) or []):
        for req in ("service", "resource", "severity", "problem", "remediation"):
            if not f.get(req):
                errs.append(f"ai_findings.json[{i}]: campo obrigatório ausente '{req}'")
        if f.get("severity") and f["severity"] not in SEVS:
            errs.append(f"ai_findings.json[{i}].severity inválida: {f['severity']}")
        if f.get("category") and f["category"] not in CATS:
            errs.append(f"ai_findings.json[{i}].category inválida: '{f['category']}' (use uma de {sorted(CATS)})")

    for i, p in enumerate(load("attack_paths.json", list) or []):
        reqs = ("title", "severity", "narrative", "analysis", "evidence", "detections", "contain", "validate") \
            if p.get("group") == "blue" else ("title", "severity", "narrative", "analysis", "evidence", "steps", "components", "mitigations")
        for req in reqs:
            if not p.get(req):
                errs.append(f"attack_paths.json[{i}]: campo obrigatório ausente '{req}' "
                            "(todo caminho precisa dizer como foi identificado, o que foi analisado e quais componentes corrigir)")
        if p.get("severity") and p["severity"] not in SEVS:
            errs.append(f"attack_paths.json[{i}].severity inválida")
        # v4: grupos correlation (padrão) | red | blue
        grp = p.get("group", "correlation")
        if grp not in ("correlation", "red", "blue"):
            errs.append(f"attack_paths.json[{i}].group deve ser correlation, red ou blue")
        if grp in ("red", "blue"):
            t = p.get("technique") or {}
            if not (isinstance(t, dict) and str(t.get("id", "")).startswith("T") and t.get("name") and t.get("tactic")):
                errs.append(f"attack_paths.json[{i}]: itens red/blue exigem technique {{id: 'T....', name, tactic}} do MITRE ATT&CK")
            if not p.get("validate"):
                errs.append(f"attack_paths.json[{i}]: itens red/blue exigem 'validate' (como testar numa janela autorizada)")
        if grp == "blue" and not p.get("detections"):
            errs.append(f"attack_paths.json[{i}]: item blue exige 'detections' [{{control, signal, ok, status}}]")
        for lk in ("evidence", "steps", "mitigations", "resources"):
            if lk in p and not isinstance(p[lk], list):
                errs.append(f"attack_paths.json[{i}].{lk} deve ser lista de textos")
        comps = p.get("components")
        if comps is not None and not isinstance(comps, list):
            errs.append(f"attack_paths.json[{i}].components deve ser lista de objetos")
        for j, c in enumerate(comps or []):
            if not isinstance(c, dict) or not c.get("resource") or not c.get("fix"):
                errs.append(f"attack_paths.json[{i}].components[{j}]: precisa de 'resource' e 'fix' (e idealmente 'service', 'issue', 'finding_id')")
            elif c.get("finding_id") and ids and c["finding_id"] not in ids:
                warns.append(f"attack_paths.json[{i}].components[{j}].finding_id '{c['finding_id']}' não existe em findings.json")

    for i, v in enumerate(load("ai_versions.json", list) or []):
        for req in ("resource", "component"):
            if not v.get(req):
                errs.append(f"ai_versions.json[{i}]: campo obrigatório ausente '{req}'")
        for c in v.get("cves") or []:
            if not isinstance(c, dict) or not str(c.get("id", "")).startswith(("CVE-", "GHSA-")):
                errs.append(f"ai_versions.json[{i}].cves: cada item precisa de 'id' CVE-/GHSA- ({c})")

    sp = os.path.join(ai, "executive_summary.md")
    if os.path.exists(sp) and "<html" in open(sp, encoding="utf-8").read().lower():
        errs.append("executive_summary.md deve ser Markdown, não HTML")
    return errs, warns


def main():
    if len(sys.argv) < 2:
        sys.exit("uso: validate_ai.py <pasta-da-execucao>")
    errs, warns = validate(sys.argv[1])
    for w in warns:
        print("AVISO:", w)
    for e in errs:
        print("ERRO:", e)
    print("OK — formato válido" if not errs else f"{len(errs)} erro(s): corrija os arquivos em ai/ e valide de novo")
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
