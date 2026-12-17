#!/usr/bin/env python3
"""
site_config.py - v6: configuracao do site com varias contas (GitHub Pages) e de onde vem produto/ambiente.

Arquivo audit-site.json (na raiz do repositorio do site; modelo em templates/repo/audit-site.json):
{
  "title": "Segurança AWS",
  "github": {"api": "https://github.empresa.com.br/api/v3", "repo": "seguranca/aws-auditoria", "branch": "audit-status"},
  "produtos": {"111122223333": {"produto": "Pagamentos", "ambiente": "prd"}}
}
- github: onde a equipe grava o status (o token NUNCA fica aqui; cada pessoa cola o seu na pagina).
- produtos: opcional. Sem entrada para a conta, produto e ambiente saem do alias: "pagamentos-prd",
  "pagamentos-hml", "prd-pagamentos" etc. Sem alias reconhecivel: produto = alias, ambiente vazio.
"""
import json
import os
import re

CONFIG_NAME = "audit-site.json"
ENV_ALIASES = {"dev": "dev", "develop": "dev", "desenv": "dev", "sbx": "dev", "sandbox": "dev",
               "hom": "hom", "hml": "hom", "homolog": "hom", "homologacao": "hom", "stg": "hom", "staging": "hom", "qa": "hom", "uat": "hom",
               "prd": "prd", "prod": "prd", "production": "prd", "producao": "prd"}
ENV_ORDER = ["dev", "hom", "prd"]


def find_config(site_dir=None, explicit=None):
    """Procura audit-site.json: caminho explicito, pasta atual, pasta acima do site."""
    cands = [explicit] if explicit else []
    cands.append(os.path.join(os.getcwd(), CONFIG_NAME))
    if site_dir:
        cands.append(os.path.join(os.path.dirname(os.path.abspath(site_dir)), CONFIG_NAME))
        cands.append(os.path.join(os.path.abspath(site_dir), CONFIG_NAME))
    for c in cands:
        if c and os.path.exists(c):
            return c
    if explicit:
        raise FileNotFoundError(explicit)
    return None


def load_config(path):
    if not path:
        return {}
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg, dict):
        raise ValueError(f"{path}: esperado um objeto JSON")
    gh = cfg.get("github") or {}
    for k in ("token", "pat", "password"):
        if k in gh:
            raise ValueError(f"{path}: não coloque token no arquivo de configuração (campo github.{k})")
    return cfg


def product_env(account_id, alias, cfg):
    """Devolve (produto, ambiente) para a conta."""
    m = (cfg.get("produtos") or {}).get(str(account_id)) or {}
    if m.get("produto") or m.get("ambiente"):
        return m.get("produto") or (alias or str(account_id)), (m.get("ambiente") or "").lower()
    a = (alias or "").strip()
    if a:
        parts = [p for p in re.split(r"[-_.\s]+", a) if p]
        if len(parts) > 1 and parts[-1].lower() in ENV_ALIASES:
            return "-".join(parts[:-1]), ENV_ALIASES[parts[-1].lower()]
        if len(parts) > 1 and parts[0].lower() in ENV_ALIASES:
            return "-".join(parts[1:]), ENV_ALIASES[parts[0].lower()]
        return a, ""
    return str(account_id), ""
