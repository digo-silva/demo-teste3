#!/usr/bin/env python3
"""
gh_status.py - status da equipe no GitHub (v6). Este script so LE do GitHub; nunca grava nem publica.

  pull   baixa o JSON de status (padrao: branch audit-status, status/<conta>.json) para um arquivo local.
         O build_report.py usa a mesma funcao para levar o status da equipe para a nova varredura.
  check  antes de publicar o relatorio no GitHub Pages: confere se o repositorio e privado/interno e se o
         site do Pages esta privado. Sai com codigo 1 se algo estiver publico ou nao puder ser confirmado.

Token: variavel de ambiente GH_TOKEN ou GITHUB_TOKEN (nunca e impresso nem gravado).
  pull  precisa de Contents: read no repositorio.
  check precisa de Metadata: read e Pages: read.
Servidor (--api):
  GitHub.com / Enterprise Cloud           https://api.github.com   (padrao)
  Enterprise Cloud com residencia de dados https://api.<subdominio>.ghe.com
  Enterprise Server                        https://<host>/api/v3   (Pages: confirme com o admin que exige login)

Uso:
  GH_TOKEN=... python3 gh_status.py pull  --repo empresa/seguranca-aws --path status/111122223333.json --out status.json
  GH_TOKEN=... python3 gh_status.py check --repo empresa/seguranca-aws
"""
import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_API = "https://api.github.com"
DEFAULT_BRANCH = "audit-status"


def token_from_env():
    return os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""


def default_path(account_ids):
    ids = sorted(str(a) for a in account_ids if a)
    if len(ids) == 1:
        return f"status/{ids[0]}.json"
    return "status/consolidado-" + "-".join(ids) + ".json"


def _enc(p):
    return "/".join(urllib.parse.quote(x, safe="") for x in str(p).split("/"))


def _get(api, path, token, accept="application/vnd.github+json"):
    """GET na API. Devolve (status, corpo em bytes). Nunca levanta excecao por HTTP."""
    req = urllib.request.Request(api.rstrip("/") + path, method="GET", headers={
        "Accept": accept, "Authorization": f"Bearer {token}", "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "aws-security-audit"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        body = e.read()
        e.close()
        return e.code, body


def _msg(code, body):
    try:
        m = json.loads(body or b"{}").get("message", "")
    except ValueError:
        m = ""
    hint = {401: "token inválido ou expirado", 403: "token sem permissão ou aprovação/SSO pendente",
            404: "repositório, branch ou arquivo não encontrado (ou token sem acesso)"}.get(code, "")
    return f"GitHub {code}: {hint or m or 'erro'}"


def pull(api, repo, branch, path, token):
    """Le o JSON de status. Devolve o dict, ou None se o arquivo/branch ainda nao existe."""
    q = f"/repos/{_enc(repo)}/contents/{_enc(path)}?ref={urllib.parse.quote(branch, safe='')}"
    code, body = _get(api, q, token)
    if code == 404:
        return None
    if code != 200:
        raise RuntimeError(_msg(code, body))
    meta = json.loads(body)
    raw = base64.b64decode(meta.get("content") or "") if meta.get("content") else b""
    if not raw and meta.get("size"):  # acima de 1 MB a API nao manda o conteudo junto
        code, raw = _get(api, q, token, accept="application/vnd.github.raw+json")
        if code != 200:
            raise RuntimeError(_msg(code, raw))
    data = json.loads(raw.decode("utf-8")) if raw else None
    if data is not None and not isinstance(data.get("items"), dict):
        raise RuntimeError("o arquivo do GitHub não está no formato audit-status (falta 'items')")
    return data


def check(api, repo, token):
    """Confere visibilidade antes de publicar. Devolve (problemas, avisos)."""
    problems, notes = [], []
    code, body = _get(api, f"/repos/{_enc(repo)}", token)
    if code != 200:
        return [_msg(code, body)], notes
    r = json.loads(body)
    vis = r.get("visibility") or ("private" if r.get("private") else "public")
    if not r.get("private"):
        problems.append(f"repositório {repo} é público: o relatório e o status expõem as vulnerabilidades da conta")
    else:
        notes.append(f"repositório {repo}: {vis}")
    code, body = _get(api, f"/repos/{_enc(repo)}/pages", token)
    if code == 404:
        notes.append("GitHub Pages não está ligado neste repositório (o status funciona mesmo assim; o relatório pode ser aberto localmente)")
    elif code != 200:
        problems.append("não consegui ler a configuração do Pages (" + _msg(code, body) + "); o token precisa de Pages: read")
    else:
        p = json.loads(body)
        if p.get("public") is True:
            problems.append("o site do GitHub Pages está PÚBLICO. Em Settings > Pages, mude Visibility para Private antes de publicar")
        elif p.get("public") is False:
            notes.append("GitHub Pages privado (só quem tem acesso de leitura ao repositório abre o site)")
        elif api.rstrip("/") != DEFAULT_API:
            # GitHub Enterprise Server: a visibilidade vem da instancia (modo privado), nao do repositorio
            notes.append("Enterprise Server: a API não informa a visibilidade do Pages. Confirme com o admin que a "
                         "instância está em modo privado e que 'Public Pages' está desligado (o site exige login)")
        else:
            problems.append("a API não informou a visibilidade do Pages; confirme em Settings > Pages que está Private")
    return problems, notes


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("pull", help="baixar o status da equipe para um arquivo local")
    p2 = sub.add_parser("check", help="conferir se repositório e Pages são privados antes de publicar")
    for p in (p1, p2):
        p.add_argument("--repo", required=True, help="dono/repo")
        p.add_argument("--api", default=DEFAULT_API)
    p1.add_argument("--branch", default=DEFAULT_BRANCH)
    p1.add_argument("--path", required=True, help="ex.: status/111122223333.json")
    p1.add_argument("--out", required=True)
    a = ap.parse_args()
    tok = token_from_env()
    if not tok:
        sys.exit("defina GH_TOKEN (ou GITHUB_TOKEN) com um token só de leitura deste repositório")
    if a.cmd == "pull":
        try:
            data = pull(a.api, a.repo, a.branch, a.path, tok)
        except RuntimeError as e:
            sys.exit(str(e))
        if data is None:
            sys.exit(f"{a.path} ainda não existe na branch {a.branch} (ninguém gravou status ainda)")
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1)
        print(json.dumps({"arquivo": a.out, "itens": len(data.get("items", {})), "acoes": len(data.get("log", []))}, ensure_ascii=False))
    else:
        problems, notes = check(a.api, a.repo, tok)
        for n in notes:
            print("ok:", n)
        for p in problems:
            print("BLOQUEIO:", p, file=sys.stderr)
        sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
