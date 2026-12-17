#!/usr/bin/env python3
"""
build_report.py - Etapa 4 da skill aws-security-audit: gera a pagina interativa (HTML autocontido).

Junta a saida do analyze.py (findings, versions, exposure, inventory, coverage) com os
artefatos opcionais da analise profunda (etapa 3, pasta ai/ dentro da execucao):
  ai/ai_findings.json       novos achados (mesmo esquema de findings.json)
  ai/ai_annotations.json    {"<id do achado>": {"severity": "HIGH", "priority": 1, "note": "..."}}
  ai/attack_paths.json      [{"title","severity","likelihood","impact","narrative","analysis","evidence":[],"steps":[],
                              "components":[{"resource","service","issue","fix","finding_id"}],"mitigations":[]}]
  (tambem le gateways.json, attack_paths_rules.json e graph.json gerados pelo analyze.py)

Progresso (checkboxes "resolvido"): a pagina salva no navegador e pode exportar audit-status.json.
Para levar o progresso para um novo relatorio: --status audit-status.json (ou deixe o arquivo ao lado do --out).
  ai/ai_versions.json       [{"service","resource","component","current","cves":[{"id","severity","summary"}],"ai_note","status"}]
  ai/executive_summary.md   resumo executivo em markdown

Uso:
  python3 build_report.py <execucao> [--title "..."]
      -> grava/atualiza audit-out/<conta>/relatorio-<alias>-<conta>.html (um arquivo fixo por conta)
  python3 build_report.py <execucao> [<execucao2> ...] --out relatorio.html
      (varias execucoes = varias contas consolidadas na mesma pagina)

Continuidade (v5): se o arquivo de saida ja existe, o progresso e o historico gravados nele sao herdados.
A nova varredura e comparada com a anterior:
  - achado marcado como resolvido que ainda aparece  -> volta para aberto ("ainda detectado")
  - achado marcado como resolvido que sumiu           -> "confirmado pela varredura"
  - achado que sumiu sem ninguem marcar               -> entra em Resolvidos como "corrigido (varredura)"
  - achado que nao existia na varredura anterior      -> "novo"
  - item com status Falso positivo, Cancelado ou Risco aceito -> nao e reaberto (v6)
O arquivo anterior fica salvo como <nome>-anterior.html (sempre o mesmo nome, sobrescrito).

Equipe no GitHub (v6): --gh-repo empresa/seguranca-aws grava no relatorio onde fica o status compartilhado
(padrao: branch audit-status, arquivo status/<conta>.json). A pagina le e grava esse JSON pela API do GitHub
com o token de cada pessoa. A configuracao e herdada pelos proximos relatorios da mesma conta.
Antes de reconciliar, o build le esse JSON (so leitura) com GH_TOKEN/GITHUB_TOKEN, para que itens marcados
pela equipe sejam reabertos ou confirmados. Sem token, o build para; use --no-gh-pull para gerar mesmo assim.

Site com varias contas (v6): --site docs grava em docs/contas/<conta>/index.html e usa esse arquivo publicado como
"relatorio anterior" (quem rodar depois, de qualquer maquina, continua de onde parou). A configuracao da equipe e
de produto/ambiente vem de audit-site.json. Depois rode publish_site.py para atualizar a pagina central.

Contas grandes (v6): caminhos de ataque da mesma regra (mesmo padrao ou mesma tecnica ATT&CK) viram um card so,
com a lista de casos. --group-min 0 desliga.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from validate_ai import validate  # noqa: E402
import frameworks  # noqa: E402  (v4)
import gh_status  # noqa: E402  (v6)
import site_config  # noqa: E402  (v6)

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "..", "assets", "report_template.html")
SEVS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def load(path, default):
    try:
        with open(path) as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default
    except ValueError as e:
        print(f"aviso: JSON inválido em {path}: {e}", file=sys.stderr)
        return default


def read_text(path):
    try:
        with open(path) as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def extract_block(html, block_id):
    """Le um bloco <script id=... type=application/json> de um relatorio ja gerado."""
    if not html:
        return None
    m = re.search(r'<script id="' + block_id + r'" type="application/json">(.*?)</script>', html, re.S)
    if not m or m.group(1).strip().startswith("__"):
        return None
    try:
        return json.loads(m.group(1))
    except ValueError:
        return None


# v6: juncao por campo (mesma regra do template). "fat" guarda quando cada grupo de campos mudou.
FGROUPS = {"status": ("status", "done", "accepted", "reopened", "confirmed", "auto"), "owner": ("owner",), "note": ("note",)}


def merge_item(cur, v):
    if not cur:
        return v
    newer = str(v.get("at", "")) > str(cur.get("at", ""))
    if not (v.get("fat") and cur.get("fat")):
        return v if newer else cur
    o, n = (cur, v) if newer else (v, cur)
    m = {**o, **n, "fat": {}}
    for g, fields in FGROUPS.items():
        tv, tc = str(v["fat"].get(g, "")), str(cur["fat"].get(g, ""))
        src = v if tv > tc else cur if tv < tc else n
        for f in fields:
            if f in src:
                m[f] = src[f]
            else:
                m.pop(f, None)
        if tv or tc:
            m["fat"][g] = max(tv, tc)
    return m


def merge_status(*sources):
    """Mescla progresso: por campo (status, responsavel, observacao) vence o mais recente; o historico e unido sem repetir."""
    out = {"version": 2, "items": {}, "log": []}
    seen = set()
    for st in sources:
        if not st:
            continue
        for k, v in (st.get("items") or {}).items():
            out["items"][k] = merge_item(out["items"].get(k), v)
        for e in st.get("log") or []:
            key = (e.get("at"), e.get("k"), e.get("action"))
            if key not in seen:
                seen.add(key)
                out["log"].append(e)
    out["log"].sort(key=lambda e: str(e.get("at", "")))
    return out


# v6: agrupamento de caminhos da mesma regra
PATTERN_LABEL = {
    "corr.public_instance": "Instâncias públicas: acesso inicial e roubo de credenciais via IMDSv1",
    "corr.supply_chain": "Supply chain: repositórios do GitHub assumem roles da conta",
    "corr.api": "APIs com endpoints sem autenticação até o backend",
    "corr.exfil": "Exfiltração direta de dados",
    "corr.dns": "Subdomain takeover",
    "corr.root": "Comprometimento da conta root",
}
_STOP = {"via", "em", "de", "da", "do", "das", "dos", "para", "com", "a", "o", "e", "no", "na", "consegue", "conseguem"}


def _common_title(titles):
    pre = os.path.commonprefix(titles)
    words = pre.split(" ")
    if not pre.endswith(" "):
        words = words[:-1]  # ultima palavra pode estar cortada
    while words and (not words[-1].strip() or words[-1].lower().strip(":,(") in _STOP):
        words.pop()
    t = " ".join(words).rstrip(" :,(-")
    return t if len(t) >= 10 else ""


def _group_key(p):
    g = p.get("group", "correlation")
    if str(p.get("origin", "")).startswith("Análise IA"):
        return None  # caminhos da etapa 3 ficam como estao
    if p.get("pattern"):
        return f"{g}|{p['pattern']}"
    t = (p.get("technique") or {}).get("id")
    if g in ("red", "blue") and t:
        return f"{g}|{t}|{'alerta' if p.get('incident') else ''}"
    return None


def group_paths(data, status, min_size=2):
    """Junta caminhos da mesma regra num card com a lista de casos. Devolve quantos grupos foram criados."""
    if not min_size:
        return 0
    by, out, order = {}, [], []
    for p in data["attack_paths"]:
        k = _group_key(p)
        if not k:
            out.append(p)
            continue
        key = (p.get("account_id"), k)
        if key not in by:
            by[key] = []
            order.append(key)
        by[key].append(p)
    gid_of, n = {}, 0
    items = status["items"]
    for key in order:
        ps = by[key]
        if len(ps) < min_size:
            out.extend(ps)
            continue
        ps.sort(key=lambda x: (SEVS.index(x.get("severity")) if x.get("severity") in SEVS else 9, not x.get("incident")))
        rep = ps[0]
        gid = "pg" + hashlib.sha1(f"{key[0]}|{key[1]}".encode()).hexdigest()[:13]
        label = (PATTERN_LABEL.get(rep.get("pattern")) or _common_title([x.get("title", "") for x in ps])
                 or (rep.get("technique") or {}).get("name") or rep.get("title", ""))
        g = dict(rep)
        g.update({"id": gid, "grouped": True, "group_key": key[1], "title": f"{label} ({len(ps)} casos)",
                  "components": (rep.get("components") or [])[:12], "incident": any(x.get("incident") for x in ps),
                  "members": [{"id": x["id"], "title": x.get("title", ""), "severity": x.get("severity"),
                               "detectable": x.get("detectable"), "incident": bool(x.get("incident")),
                               "resources": list(dict.fromkeys(c.get("resource") for c in (x.get("components") or []) if c.get("resource")))[:4],
                               "finding_ids": [c["finding_id"] for c in (x.get("components") or []) if c.get("finding_id")][:8]}
                              for x in ps]})
        dets = {x.get("detectable") for x in ps if x.get("detectable")}
        if dets:
            g["detectable"] = "Não" if "Não" in dets else ("Parcial" if "Parcial" in dets else "Sim")
        for x in ps:
            gid_of[x["id"]] = gid
        gk = "p:" + gid
        if gk not in items:  # marcacoes antigas, feitas caso a caso: o grupo herda a mais recente
            cands = [items["p:" + x["id"]] for x in ps if "p:" + x["id"] in items]
            if cands:
                items[gk] = dict(max(cands, key=lambda v: str(v.get("at", ""))))
        out.append(g)
        n += 1
    for p in out:
        if p.get("pair") in gid_of:
            p["pair"] = gid_of[p["pair"]]
    data["attack_paths"] = out
    return n


def scan_date(run_dirs):
    """Data da varredura a partir do nome da pasta (AAAAMMDD-HHMMSS); se nao der, agora."""
    best = None
    for rd in run_dirs:
        m = re.search(r"(\d{8})-(\d{6})", os.path.basename(os.path.normpath(rd)))
        if m:
            d = dt.datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc)  # collect.py usa UTC
            best = max(best, d) if best else d
    return best or dt.datetime.now(dt.timezone.utc)


def reconcile(data, status, prev, when):
    """Compara a varredura atual com a anterior e ajusta o progresso. Devolve o resumo da comparacao."""
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    day = when.strftime("%d/%m/%Y")
    items, log = status["items"], status["log"]
    cur = {f["id"]: f for f in data["findings"]}
    legacy = {f["legacy_id"]: f["id"] for f in data["findings"] if f.get("legacy_id")}
    # migra marcacoes feitas com o id antigo (v4) para o id novo
    for old, new in legacy.items():
        if "f:" + old in items and "f:" + new not in items:
            items["f:" + new] = items.pop("f:" + old)
    prev_f = {}
    for f in (prev or {}).get("findings", []):
        prev_f[legacy.get(f["id"], f["id"])] = f
    summ = {"new": 0, "reopened": 0, "confirmed": 0, "gone": 0}
    for fid, f in cur.items():
        pf = prev_f.get(fid)
        if prev is not None and pf is None:
            f["scan_state"] = "novo"
            summ["new"] += 1 if not f.get("duplicate_of") else 0
        f["first_seen"] = (pf or {}).get("first_seen") or ((prev or {}).get("scan_date") if pf else None) or day
    for k, it in list(items.items()):
        if not k.startswith("f:") or not it.get("done"):
            continue
        fid = k[2:]
        status = it.get("status") or ("accepted" if it.get("accepted") else "done")
        if fid in cur and status == "done" and not it.get("auto"):  # v6: falso positivo, cancelado e risco aceito nao reabrem
            if str(it.get("at", "")) < when.isoformat():  # marcado antes desta varredura e ainda presente
                it.update({"done": False, "status": "open", "reopened": {"marked_at": it.get("at"), "marked_by": it.get("by", ""), "seen": day},
                           "at": now, "by": "varredura", "fat": {**(it.get("fat") or {}), "status": now}})
                log.append({"at": now, "k": k, "action": "reaberto", "by": "varredura", "label": it.get("label", ""),
                            "note": f"marcado como resolvido, mas ainda detectado em {day}"})
                summ["reopened"] += 1
        elif fid not in cur and not it.get("confirmed"):
            it["confirmed"] = day
            if it.get("fat"):
                it["fat"] = {**it["fat"], "status": now}
            log.append({"at": now, "k": k, "action": "confirmado", "by": "varredura", "label": it.get("label", ""),
                        "note": f"não detectado na varredura de {day}"})
            summ["confirmed"] += 1
    for fid, pf in prev_f.items():
        k = "f:" + fid
        if fid in cur or (items.get(k) or {}).get("done") or pf.get("duplicate_of"):
            continue
        items[k] = {"done": True, "status": "done", "auto": True, "confirmed": day, "at": now, "by": "varredura", "type": "Achado",
                    "label": f"{pf.get('service')} · {pf.get('resource')}: {str(pf.get('problem'))[:120]}",
                    "sev": pf.get("severity"), "svc": pf.get("service"), "acct": pf.get("account_alias") or pf.get("account_id"),
                    "note": f"Corrigido: não detectado na varredura de {day}", "fat": {"status": now, "note": now}}
        log.append({"at": now, "k": k, "action": "sumiu", "by": "varredura", "label": items[k]["label"]})
        summ["gone"] += 1
    return summ


def snapshot(data, status, when, summ, key):
    items = status["items"]
    sev = {s: 0 for s in SEVS}
    for f in data["findings"]:
        if f.get("duplicate_of") or (items.get("f:" + f["id"]) or {}).get("done"):
            continue
        sev[f["severity"]] += 1
    return {"key": key, "date": when.strftime("%d/%m/%Y"), "iso": when.isoformat(), "open": sev,
            "total_open": sum(sev.values()), "found": sum(1 for f in data["findings"] if not f.get("duplicate_of")), **summ}


def build(run_dirs, title, status=None, prev=None, sync=None, site=None, group_min=2):
    data = {"generated": dt.datetime.now().strftime("%d/%m/%Y %H:%M"), "findings": [], "versions": [],
            "exposure": [], "attack_paths": [], "runs": [], "summaries": [], "gateways": {},
            "graph": {"nodes": [], "edges": []}, "tool_version": "6.0.0"}
    if site:
        data["site"] = site  # v6: pagina dentro do site com varias contas
    if sync and sync.get("repo"):
        data["sync"] = sync  # v6: onde fica o status da equipe (sem token: o token fica so no navegador de cada pessoa)
    multi = len(run_dirs) > 1
    for rd in run_dirs:
        cov = load(os.path.join(rd, "coverage.json"), {})
        acct, alias = cov.get("account_id"), cov.get("account_alias")
        findings = load(os.path.join(rd, "findings.json"), [])
        ai = os.path.join(rd, "ai")
        ann = load(os.path.join(ai, "ai_annotations.json"), {})
        legacy_map = {f["legacy_id"]: f["id"] for f in findings if f.get("legacy_id")}
        for f in findings:
            a = ann.get(f["id"]) or ann.get(f.get("legacy_id") or "")  # v5: aceita id antigo
            if not a:
                continue
            if a.get("severity") in SEVS and a["severity"] != f["severity"]:
                f["severity_original"], f["severity"], f["ai_adjusted"] = f["severity"], a["severity"], True
            if a.get("priority") is not None:
                f["priority"] = a["priority"]
            if a.get("note"):
                f["ai_note"] = a["note"]
            if a.get("false_positive"):
                f["duplicate_of"] = "falso-positivo"
                f["ai_note"] = (f.get("ai_note") or "") + " [marcado como falso positivo pela IA]"
        for f in load(os.path.join(ai, "ai_findings.json"), []):
            f.setdefault("account_id", acct)
            f.setdefault("account_alias", alias)
            f.setdefault("source", "Análise IA (Mythos)")
            f.setdefault("region", "global")
            f.setdefault("category", "Configuração")
            f.setdefault("wa_pillar", "Segurança")
            f.setdefault("check_id", "AI." + (f.get("category") or "x")[:20])
            f.setdefault("references", [])
            if f.get("severity") not in SEVS:
                f["severity"] = "MEDIUM"
            f.setdefault("id", "ai" + hashlib.sha1(json.dumps(f, sort_keys=True, default=str).encode()).hexdigest()[:12])
            findings.append(f)
        for f in findings:  # v4: frameworks tambem para achados da IA e de execucoes antigas
            if "frameworks" not in f:
                f["frameworks"] = frameworks.map_finding(f)
        data["findings"].extend(findings)
        versions = load(os.path.join(rd, "versions.json"), [])
        aiv = load(os.path.join(ai, "ai_versions.json"), [])
        for v in versions:
            v.setdefault("account_alias", alias)
            for x in aiv:
                if x.get("resource") == v.get("resource") and x.get("component", v.get("component")) == v.get("component"):
                    for k in ("cves", "ai_note", "status", "latest", "eol"):
                        if x.get(k):
                            v[k] = x[k]
        data["versions"].extend(versions)
        for e in load(os.path.join(rd, "exposure.json"), []):
            e.setdefault("account_alias", alias)
            data["exposure"].append(e)
        data["gateways"].update(load(os.path.join(rd, "gateways.json"), {}))
        g = load(os.path.join(rd, "graph.json"), {"nodes": [], "edges": []})
        pref = (lambda i: i if (not multi or i == "internet" or i.startswith(("ext:github", "acct:"))) else f"{acct}:{i}")
        have = {n["id"] for n in data["graph"]["nodes"]}
        for n in g.get("nodes", []):
            n["id"] = pref(n["id"])
            n["account_id"] = acct
            if n["id"] not in have:
                data["graph"]["nodes"].append(n)
                have.add(n["id"])
        for e in g.get("edges", []):
            data["graph"]["edges"].append({"s": pref(e["s"]), "t": pref(e["t"]), "label": e.get("label", "")})
        for p in load(os.path.join(rd, "attack_paths_rules.json"), []):
            p.setdefault("account_id", acct)
            p.setdefault("account_alias", alias)
            p.setdefault("origin", "Regra interna")
            p.setdefault("group", "correlation")
            data["attack_paths"].append(p)
        for p in load(os.path.join(ai, "attack_paths.json"), []):
            p.setdefault("account_id", acct)
            p.setdefault("account_alias", alias)
            p["origin"] = "Análise IA"
            for c in p.get("components") or []:  # v5: traduz id antigo de achado para o novo
                c["finding_id"] = legacy_map.get(c.get("finding_id"), c.get("finding_id"))
            p.setdefault("group", "correlation")
            # v4: a v3 nao dava id aos caminhos da IA (todos dividiam o mesmo checkbox)
            p.setdefault("id", "p" + hashlib.sha1(f"{acct}|ai|{p['group']}|{p.get('title')}".encode()).hexdigest()[:14])
            data["attack_paths"].append(p)
        summ = read_text(os.path.join(ai, "executive_summary.md"))
        if summ:
            data["summaries"].append({"account": f"{alias or ''} ({acct})", "markdown": summ})
        data["runs"].append({"account_id": acct, "account_alias": alias, "coverage": cov,
                             "inventory": load(os.path.join(rd, "inventory.json"), {})})
    # v5: continuidade com o relatorio anterior
    when = scan_date(run_dirs)
    status = merge_status(status)
    data["paths_raw"] = len(data["attack_paths"])
    data["paths_groups"] = group_paths(data, status, group_min)
    summ = reconcile(data, status, prev, when)
    data["scan_date"] = when.strftime("%d/%m/%Y")
    data["previous_scan"] = (prev or {}).get("scan_date")
    key = "|".join(sorted(os.path.basename(os.path.normpath(r)) for r in run_dirs))
    hist = [h for h in (prev or {}).get("history", []) if h.get("key") != key]
    data["history"] = sorted(hist + [snapshot(data, status, when, summ, key)], key=lambda h: h.get("iso", ""))
    data["scan_summary"] = summ
    with open(TEMPLATE) as fh:
        html = fh.read()
    payload = json.dumps(data, ensure_ascii=False, default=str)
    payload = payload.replace("<", "\\u003c")  # impede fechar o <script> e comentarios HTML
    st = json.dumps(status or {"version": 2, "items": {}, "log": []}, ensure_ascii=False).replace("<", "\\u003c")
    html = html.replace("__TITLE__", title.replace("<", "&lt;")).replace("__DATA__", payload).replace("__STATUS__", st)
    return html, data


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+", help="pastas de execucao (saida do collect/analyze)")
    ap.add_argument("--out", help="arquivo do relatorio. Padrao com uma conta: <pasta da conta>/relatorio-<alias>-<conta>.html")
    ap.add_argument("--title", default="Auditoria de segurança AWS")
    ap.add_argument("--force", action="store_true", help="gerar mesmo com erros de formato em ai/")
    ap.add_argument("--status", help="audit-status.json com o progresso (itens marcados como resolvidos) a embutir na página. "
                                     "Padrão: usa audit-status.json ao lado do --out, se existir")
    ap.add_argument("--gh-repo", help="v6: repositório privado (dono/repo) onde a equipe grava o status. Herdado nas próximas varreduras")
    ap.add_argument("--gh-branch", help=f"branch do status (padrão {gh_status.DEFAULT_BRANCH})")
    ap.add_argument("--gh-path", help="arquivo do status (padrão status/<conta>.json)")
    ap.add_argument("--gh-api", help=f"servidor da API (padrão {gh_status.DEFAULT_API}; Enterprise Server: https://<host>/api/v3)")
    ap.add_argument("--gh-off", action="store_true", help="remove a configuração de equipe no GitHub deste relatório")
    ap.add_argument("--no-gh-pull", action="store_true", help="não ler o status do GitHub antes de reconciliar (itens marcados só no GitHub não serão reabertos/confirmados)")
    ap.add_argument("--site", help="v6: pasta do site (ex.: docs). Grava em <site>/contas/<conta>/index.html; depois rode publish_site.py")
    ap.add_argument("--config", help="v6: audit-site.json (padrão: procura na pasta atual e acima do --site)")
    ap.add_argument("--group-min", type=int, default=2, help="v6: agrupar caminhos da mesma regra a partir de N casos (0 desliga)")
    args = ap.parse_args()
    bad = False
    for rd in args.runs:
        if not os.path.exists(os.path.join(rd, "findings.json")):
            sys.exit(f"{rd} não tem findings.json — rode analyze.py antes.")
        errs, warns = validate(rd)
        for w in warns:
            print(f"AVISO [{rd}]: {w}", file=sys.stderr)
        for e in errs:
            print(f"ERRO [{rd}]: {e}", file=sys.stderr)
        bad = bad or bool(errs)
    if bad and not args.force:
        sys.exit("Arquivos da etapa 3 fora do formato. Corrija (veja references/ai-output-schemas.md) ou use --force.")
    local_default, site, cfg = None, None, {}
    if len(args.runs) == 1:
        cov = load(os.path.join(args.runs[0], "coverage.json"), {})
        acct, alias = cov.get("account_id") or "conta", cov.get("account_alias") or ""
        name = "relatorio-" + (re.sub(r"[^A-Za-z0-9_-]+", "-", alias) + "-" if alias else "") + f"{acct}.html"
        local_default = os.path.join(os.path.dirname(os.path.abspath(os.path.normpath(args.runs[0]))), name)
    if args.site or args.config:
        try:
            cfg = site_config.load_config(site_config.find_config(args.site, args.config))
        except (OSError, ValueError) as e:
            sys.exit(f"configuração do site: {e}")
        gh = cfg.get("github") or {}
        if gh.get("repo") and not args.gh_off:
            args.gh_repo = args.gh_repo or gh["repo"]
            args.gh_api = args.gh_api or gh.get("api")
            args.gh_branch = args.gh_branch or gh.get("branch")
    if args.site:
        if len(args.runs) != 1:
            sys.exit("--site gera uma conta por vez (uma pasta de execução).")
        produto, ambiente = site_config.product_env(acct, alias, cfg)
        site = {"root": "../../", "produto": produto, "ambiente": ambiente, "title": cfg.get("title") or ""}
        args.out = os.path.join(args.site, "contas", acct, "index.html")
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
    if not args.out:
        args.out = local_default or "relatorio-consolidado.html"
    # progresso: o que ja esta dentro do relatorio anterior + audit-status.json ao lado + --status
    old_html = read_text(args.out)
    if old_html is None and args.site and local_default:  # primeira vez no site: continua do relatorio local
        old_html = read_text(local_default)
    prev = extract_block(old_html, "audit-data")
    sources = [extract_block(old_html, "audit-status")]
    sp = os.path.join(os.path.dirname(os.path.abspath(args.out)), "audit-status.json")
    for p in (sp, args.status):
        if p and os.path.exists(p):
            sources.append(load(p, None))
    # v6: equipe no GitHub
    sync = None if args.gh_off else dict((prev or {}).get("sync") or {})
    if sync is not None and (args.gh_repo or sync.get("repo")):
        ids = [load(os.path.join(r, "coverage.json"), {}).get("account_id") for r in args.runs]
        sync.update({k: v for k, v in (("repo", args.gh_repo), ("branch", args.gh_branch), ("path", args.gh_path), ("api", args.gh_api)) if v})
        sync.setdefault("api", gh_status.DEFAULT_API)
        sync.setdefault("branch", gh_status.DEFAULT_BRANCH)
        sync.setdefault("path", gh_status.default_path(ids))
        sync["provider"] = "github"
        gh_read = "não lido (--no-gh-pull)"
        if not args.no_gh_pull:
            tok = gh_status.token_from_env()
            if not tok:
                sys.exit(f"Este relatório usa status da equipe em {sync['repo']} ({sync['branch']}:{sync['path']}). "
                         "Defina GH_TOKEN com um token de leitura desse repositório para levar o status para esta varredura, "
                         "ou use --no-gh-pull.")
            try:
                remote = gh_status.pull(sync["api"], sync["repo"], sync["branch"], sync["path"], tok)
            except (RuntimeError, OSError, ValueError) as e:
                sys.exit(f"não consegui ler o status da equipe no GitHub: {e}. Corrija ou use --no-gh-pull.")
            gh_read = f"{len(remote['items'])} itens" if remote else "ainda não existe (será criado na primeira gravação)"
            if remote:
                sources.append(remote)
        print(f"equipe no GitHub: {sync['repo']} · {sync['branch']} · {sync['path']} · status {gh_read}", file=sys.stderr)
    else:
        sync, gh_read = None, None
    status = merge_status(*sources)
    if prev:
        print(f"relatório anterior encontrado ({prev.get('scan_date') or prev.get('generated')}): "
              f"{len(status['items'])} itens de progresso herdados", file=sys.stderr)
    elif status["items"]:
        print(f"progresso embutido ({len(status['items'])} itens)", file=sys.stderr)
    html, data = build(args.runs, args.title, status, prev, sync, site, args.group_min)
    if old_html:
        # a copia anterior fica sempre fora do site (no site, o historico e o proprio git)
        ant = re.sub(r"\.html?$", "", local_default if args.site else args.out) + "-anterior.html"
        with open(ant, "w") as fh:
            fh.write(old_html)
    with open(args.out, "w") as fh:
        fh.write(html)
    print(json.dumps({"report": os.path.abspath(args.out), "contas": len(args.runs),
                      "achados": len(data["findings"]), "caminhos_de_ataque": {g: sum(1 for p in data["attack_paths"] if p.get("group") == g) for g in ("correlation", "red", "blue")},
                      "versoes": len(data["versions"]), "comparacao": data["scan_summary"],
                      "varreduras_no_historico": len(data["history"]),
                      "caminhos_agrupados": {"antes": data.get("paths_raw"), "depois": len(data["attack_paths"]), "grupos": data.get("paths_groups")},
                      "site": ({"pasta": args.site, "produto": site["produto"], "ambiente": site["ambiente"]} if site else None),
                      "equipe_github": ({"repo": sync["repo"], "branch": sync["branch"], "arquivo": sync["path"], "status": gh_read} if sync else None)},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
