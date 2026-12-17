#!/usr/bin/env python3
"""
publish_site.py - v6: monta a pagina central do site com varias contas (GitHub Pages).

Le os relatorios ja gerados em <site>/contas/<conta>/index.html (build_report.py --site <site>) e grava:
  <site>/contas.json   lista das contas com os numeros de cada uma (lida pela lista suspensa dos relatorios)
  <site>/index.html    pagina central: produtos x ambientes, criticas/altas em aberto, ultima varredura
  <site>/.nojekyll     o Pages serve os arquivos como estao (sem Jekyll)
Nao apaga nada: rodar uma conta so muda a pasta dela; as outras continuam como estavam.
Nao faz commit, push nem publica: isso e decisao de quem opera (veja docs/SITE.md).

Uso:
  python3 scripts/publish_site.py --site docs
  python3 scripts/publish_site.py --site docs --check     # tambem confere se repositorio e Pages sao privados (GH_TOKEN)
"""
import argparse
import datetime as dt
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gh_status  # noqa: E402
import site_config  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PORTAL = os.path.join(HERE, "..", "assets", "portal_template.html")
REPORT = os.path.join(HERE, "..", "assets", "report_template.html")
SEVS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
CLOSED = {"done", "cancelled", "fp", "accepted"}
TOOL_VERSION = "6.0.0"


def block(html, bid):
    m = re.search(r'<script id="' + bid + r'" type="application/json">(.*?)</script>', html, re.S)
    if not m or m.group(1).strip().startswith("__"):
        return None
    return json.loads(m.group(1))


def item_closed(it):
    if not it:
        return False
    s = it.get("status") or ("accepted" if it.get("accepted") else "done" if it.get("done") else "open")
    return s in CLOSED


def summarize(path, acct_dir, cfg):
    with open(path, encoding="utf-8") as fh:
        html = fh.read()
    data = block(html, "audit-data")
    if not data:
        raise ValueError("não é um relatório da skill (bloco audit-data ausente)")
    st = block(html, "audit-status") or {"items": {}}
    items = st.get("items") or {}
    runs = data.get("runs") or []
    if len(runs) != 1:
        raise ValueError("relatório consolidado (várias contas) não entra no site; gere uma conta por vez com --site")
    run = runs[0]
    acct, alias = str(run.get("account_id")), run.get("account_alias") or ""
    if acct != acct_dir:
        raise ValueError(f"a pasta contas/{acct_dir} contém o relatório da conta {acct}")
    site = data.get("site") or {}
    produto, ambiente = site_config.product_env(acct, alias, cfg)
    if not (cfg.get("produtos") or {}).get(acct) and site.get("produto"):
        produto, ambiente = site["produto"], site.get("ambiente") or ambiente
    live = [f for f in data.get("findings", []) if not f.get("duplicate_of")]
    ids = {s: [] for s in SEVS}
    for f in live:
        ids.setdefault(f.get("severity", "INFO"), []).append(f["id"])
    open_ = {s: sum(1 for i in ids[s] if not item_closed(items.get("f:" + i))) for s in SEVS}
    paths = data.get("attack_paths") or []
    cov = run.get("coverage") or {}
    return {
        "id": acct, "alias": alias, "produto": produto, "ambiente": ambiente,
        "url": f"contas/{acct}/index.html",
        "scan_date": data.get("scan_date"), "previous_scan": data.get("previous_scan"), "generated": data.get("generated"),
        "tool_version": data.get("tool_version"), "regions": cov.get("regions") or [],
        "total": len(live), "open": open_, "closed": len(live) - sum(open_.values()),
        "paths_total": len(paths), "paths_open": sum(1 for p in paths if not item_closed(items.get("p:" + p["id"]))),
        "exposure": len(data.get("exposure") or []),
        "scan_summary": data.get("scan_summary") or {},
        "history": [{"date": h.get("date"), "open": h.get("open")} for h in (data.get("history") or [])][-8:],
        "status_path": (data.get("sync") or {}).get("path") or f"status/{acct}.json",
        "ids": {s: v for s, v in ids.items() if v},
    }, data.get("sync")


def report_style():
    with open(REPORT, encoding="utf-8") as fh:
        t = fh.read()
    m = re.search(r"<style>(.*?)</style>", t, re.S)
    return m.group(1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--site", required=True, help="pasta do site (ex.: docs)")
    ap.add_argument("--config", help="audit-site.json (padrão: procura na pasta atual e acima do site)")
    ap.add_argument("--title", help="título da página central (padrão: title do audit-site.json)")
    ap.add_argument("--check", action="store_true", help="conferir com a API do GitHub se repositório e Pages são privados (GH_TOKEN)")
    a = ap.parse_args()
    try:
        cfg = site_config.load_config(site_config.find_config(a.site, a.config))
    except (OSError, ValueError) as e:
        sys.exit(f"configuração do site: {e}")
    base = os.path.join(a.site, "contas")
    if not os.path.isdir(base):
        sys.exit(f"{base} não existe. Gere ao menos uma conta com: build_report.py <execução> --site {a.site}")
    accounts, problems, sync = [], [], None
    for d in sorted(os.listdir(base)):
        f = os.path.join(base, d, "index.html")
        if not os.path.isfile(f):
            continue
        try:
            s, sy = summarize(f, d, cfg)
        except (ValueError, OSError) as e:
            problems.append(f"{f}: {e}")
            continue
        accounts.append(s)
        sync = sync or sy
    gh = cfg.get("github") or {}
    if gh.get("repo"):
        sync = {"api": gh.get("api") or gh_status.DEFAULT_API, "repo": gh["repo"], "branch": gh.get("branch") or gh_status.DEFAULT_BRANCH}
    elif sync:
        sync = {"api": sync.get("api"), "repo": sync.get("repo"), "branch": sync.get("branch")}
    order = {e: i for i, e in enumerate(site_config.ENV_ORDER)}
    accounts.sort(key=lambda x: (x["produto"].lower(), order.get(x["ambiente"], 9), x["alias"], x["id"]))
    title = a.title or cfg.get("title") or "Segurança AWS"
    portal = {"title": title, "generated": dt.datetime.now().strftime("%d/%m/%Y %H:%M"), "tool_version": TOOL_VERSION,
              "sync": sync, "accounts": accounts}
    with open(os.path.join(a.site, "contas.json"), "w", encoding="utf-8") as fh:
        json.dump(portal, fh, ensure_ascii=False, separators=(",", ":"))
    with open(PORTAL, encoding="utf-8") as fh:
        t = fh.read()
    payload = json.dumps(portal, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    html = (t.replace("/*__STYLE__*/", report_style()).replace("__TITLE__", title.replace("<", "&lt;"))
            .replace("__DATA__", payload))
    with open(os.path.join(a.site, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(html)
    open(os.path.join(a.site, ".nojekyll"), "a").close()
    for p in problems:
        print("AVISO:", p, file=sys.stderr)
    checked = None
    if a.check:
        tok = gh_status.token_from_env()
        if not (sync and tok):
            sys.exit("--check precisa de github.repo no audit-site.json e de GH_TOKEN")
        probs, notes = gh_status.check(sync["api"], sync["repo"], tok)
        for n in notes:
            print("ok:", n, file=sys.stderr)
        for p in probs:
            print("BLOQUEIO:", p, file=sys.stderr)
        checked = not probs
    print(json.dumps({"site": os.path.abspath(a.site), "contas": len(accounts),
                      "produtos": len({x["produto"] for x in accounts}),
                      "criticas_abertas": sum(x["open"]["CRITICAL"] for x in accounts),
                      "altas_abertas": sum(x["open"]["HIGH"] for x in accounts),
                      "avisos": len(problems), "visibilidade_conferida": checked}, ensure_ascii=False))
    if checked is False:
        sys.exit(1)


if __name__ == "__main__":
    main()
