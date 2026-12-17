# Site com várias contas no GitHub Pages (v6)

Uma página central com todas as contas e uma página por conta. Rodar a skill numa conta atualiza só a pasta dela.
O status (Aberto, Em andamento, Parado, Resolvido, Cancelado, Falso positivo, Risco aceito), o responsável e a
observação ficam no repositório, compartilhados pelo time.

```
repositório (internal)
├── AGENTS.md                 instruções para o Devin (modelo: templates/repo/AGENTS.md)
├── README.md
├── audit-site.json           servidor da API, repositório e produto/ambiente das contas (sem token)
├── .gitignore                audit-out/ fica fora
├── skill/aws-security-audit/ esta skill
├── audit-out/                dados brutos, só na máquina de quem rodou
└── docs/                     o que o GitHub Pages publica (branch main, pasta /docs)
    ├── index.html            página central: produto × DEV/HOM/PRD
    ├── contas.json           lista das contas (lida pela lista suspensa)
    ├── .nojekyll
    └── contas/<conta>/index.html   relatório completo da conta

branch audit-status
└── status/<conta>.json       status da equipe, um por conta (gravado pela página)
```

Por que assim:
- **Cada página carrega só uma conta.** Contas grandes ficam leves para as outras: a central lê só um resumo.
- **Nada é apagado.** `build_report.py --site docs` escreve só em `docs/contas/<conta>/`; `publish_site.py` refaz a
  central a partir das pastas que existem.
- **Qualquer pessoa continua de onde a outra parou.** O "relatório anterior" usado na comparação é o publicado em
  `docs/contas/<conta>/` (está no git), não um arquivo na máquina de quem rodou antes.
- **O status não depende do navegador.** Fica na branch `audit-status`; o relatório publicado não muda a cada clique.

## Parte 1: GitHub (uma vez)

### 1.1 Descobrir o endereço da API

No GitHub Enterprise **Server** (instância da empresa, como `https://github.empresa.com.br`), a API é
`https://github.empresa.com.br/api/v3`. No GitHub Enterprise Cloud é `https://api.github.com` (ou
`https://api.<subdominio>.ghe.com` com residência de dados). Esse valor vai em `audit-site.json`.

Confirme com o admin do GitHub:
- o Pages da instância **exige login** (instância em modo privado e "Public Pages" desligado);
- tokens fine-grained estão liberados (e se a organização exige aprovação deles);
- não há ruleset da organização que exija pull request em **todas** as branches. Se houver, peça uma exceção
  para a branch `audit-status` (é nela que a página grava o status).

### 1.2 Preparar o repositório

No repositório internal que você criou:

```bash
git clone https://github.empresa.com.br/<org>/<repo>.git && cd <repo>
mkdir -p skill && unzip ~/Downloads/aws-security-audit-v6.zip -d skill/
cp skill/aws-security-audit/templates/repo/AGENTS.md .
cp skill/aws-security-audit/templates/repo/README.md .
cp skill/aws-security-audit/templates/repo/.gitignore .
cp skill/aws-security-audit/templates/repo/audit-site.json .
mkdir -p docs && touch docs/.nojekyll
# edite audit-site.json: github.api, github.repo e (opcional) produtos
git add . && git commit -m "skill aws-security-audit v6 e estrutura do site" && git push
```

`audit-site.json`:

```json
{
  "title": "Segurança AWS",
  "github": {"api": "https://github.empresa.com.br/api/v3", "repo": "seguranca/aws-auditoria", "branch": "audit-status"},
  "produtos": {"111122223333": {"produto": "Pagamentos", "ambiente": "prd"}}
}
```

`produtos` é opcional. Sem entrada, produto e ambiente saem do alias da conta: `pagamentos-prd`, `prd-pagamentos`,
`cadastro-hml`, `logistica-dev` (aceita dev, develop, sbx, hom, hml, homolog, stg, staging, qa, uat, prd, prod).

### 1.3 Ligar o GitHub Pages

**Settings › Pages**: Source = *Deploy from a branch*, Branch = `main`, pasta `/docs`. A URL interna aparece ali
(`https://github-pages.../<repo>/`). A página central é essa URL; cada conta fica em `.../contas/<conta>/`.

### 1.4 Tokens

São dois usos, com permissões diferentes:

| Quem | Para quê | Permissões (fine-grained, só este repositório) |
|---|---|---|
| Cada pessoa do time | marcar status na página | Contents: **Read and write** |
| Quem roda a skill (Devin) | ler o status antes de comparar e conferir a visibilidade | Contents: Read · Metadata: Read · Pages: Read |

Na página, cada pessoa cola o próprio token uma vez em **Progresso › Equipe** (ou em **Conectar ao GitHub**). Ele
fica só no navegador dela e vale para a central e para todas as contas. O commit sai no nome dela.

## Parte 2: Devin no devcontainer

O Devin lê o `AGENTS.md` da raiz do repositório antes de começar e inclui automaticamente os primeiros 16 KiB.
O modelo em `templates/repo/AGENTS.md` já traz as regras (somente leitura, confirmar a conta, não commitar
`audit-out/`, pedir OK antes do push) e o passo a passo.

### 2.1 Ambiente

O devcontainer precisa de `python3` (3.9+), `boto3`, `aws` (CLI v2) e `git`. Credenciais entram pelo ambiente,
nunca por arquivo do repositório. Exemplo de `.devcontainer/devcontainer.json`:

```json
{
  "image": "mcr.microsoft.com/devcontainers/python:3.12",
  "features": {"ghcr.io/devcontainers/features/aws-cli:1": {}},
  "postCreateCommand": "pip install --user boto3",
  "mounts": ["source=${localEnv:HOME}/.aws,target=/home/vscode/.aws,type=bind,readonly"],
  "remoteEnv": {"GH_TOKEN": "${localEnv:GH_TOKEN_AUDITORIA}"}
}
```

- **AWS:** profile de leitura (role com `SecurityAudit` + `ViewOnlyAccess` + `scripts/iam-policy-supplement.json`).
  Com SSO, rode `aws sso login --profile <perfil>` antes de pedir a auditoria.
- **GitHub:** o token de leitura vai na variável `GH_TOKEN` (no exemplo, vinda de `GH_TOKEN_AUDITORIA` da sua
  máquina). O push usa o seu login normal do git.

### 2.2 O pedido

> auditar a conta teste-dev (111122223333) na região sa-east-1 com o profile teste-dev-audit

O Devin segue o `AGENTS.md`:

1. mostra `aws sts get-caller-identity` e espera você confirmar a conta;
2. coleta (somente leitura) e roda as regras;
3. faz a análise profunda e valida os arquivos `ai/`;
4. `build_report.py <execução> --site docs`: lê o status da equipe, compara com a página publicada da conta e grava
   `docs/contas/<conta>/index.html`;
5. `publish_site.py --site docs --check`: refaz a central e confere que repositório e Pages não estão públicos;
6. mostra o resumo e o `git status` e **pergunta se pode publicar**;
7. com o seu OK, faz commit de `docs/` e push. O Pages atualiza em alguns minutos.

Para outra conta, outro pedido igual. Cada conta é independente; a central sempre mostra todas as já publicadas.

## Parte 3: uso no dia a dia

- **Abrir:** a URL do Pages. A central mostra produto × DEV/HOM/PRD com críticas, altas e médias em aberto, data da
  última varredura (em amarelo depois de 30 dias) e quanto já foi encerrado. Com token, os números são ao vivo.
- **Trocar de conta:** a lista suspensa da central ou a do topo de cada relatório ("Todas as contas / conta").
- **Trabalhar um item:** status, responsável e observação no próprio item. Aparece para os outros em até 1 minuto.
- **Nova varredura:** pedir ao Devin de novo. Item Resolvido que ainda aparece volta para Aberto; Falso positivo,
  Cancelado e Risco aceito não voltam; Em andamento e Parado continuam.

## Contas grandes

- **Caminhos de ataque agrupados.** A mesma regra em muitos recursos (a mesma escalada em 300 roles, a mesma
  instância pública em 800 máquinas) vira um card com a análise do caso mais grave e a lista de casos, 15 por vez.
  Numa conta de teste com 4.300 caminhos, a aba ficou com 30 cards. `--group-min 0` desliga.
- **Listas paginadas.** 20 cards por grupo, com "Mostrar mais".
- **Fluxos:** no máximo 6.000 combinações montadas e 25 portas de entrada por vez.
- **Mapa completo:** acima de 400 recursos, mostra as origens e os mais graves; "mostrar todos" desenha o resto.

## Limites

- O GitHub Pages pode levar alguns minutos para mostrar um push; o status da equipe não depende disso.
- A central mostra os números do momento da publicação. Com token, recalcula com o status atual de cada conta.
- Relatório consolidado (várias contas numa página) continua existindo para uso local, mas não entra no site.
