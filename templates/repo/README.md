# Auditoria de segurança AWS: site da equipe

- **Site (GitHub Pages):** a pasta `docs/`. `docs/index.html` é a página central; cada conta fica em `docs/contas/<conta>/`.
- **Status da equipe:** branch `audit-status`, um arquivo por conta (`status/<conta>.json`), gravado pela página.
- **Skill:** `skill/aws-security-audit/` (não edite sem rodar os testes dela).
- **Configuração:** `audit-site.json` (servidor da API do GitHub, repositório e produto/ambiente de cada conta). Sem tokens.
- **Dados brutos:** `audit-out/`, só na máquina de quem rodou (está no `.gitignore`).

Para auditar uma conta, abra o repositório no devcontainer e peça ao agente: "auditar a conta `<alias>` na região
`<região>`". O passo a passo que ele segue está em `AGENTS.md`. Manual completo: `skill/aws-security-audit/docs/SITE.md`.
