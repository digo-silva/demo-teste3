# Equipe no GitHub (v6)

Várias pessoas trabalhando no mesmo relatório ao mesmo tempo. O relatório fica no GitHub Pages **privado**
e o status de todos fica num arquivo JSON do mesmo repositório, gravado pela API do GitHub com o token de cada pessoa.

Para o site com várias contas (página central + uma página por conta) e o passo a passo com o Devin, veja
`docs/SITE.md`. Este arquivo detalha só a sincronização do status.

```
 GitHub Pages privado (main, pasta /docs)        branch audit-status
 └── docs/contas/111122223333/index.html  ──lê/grava──▶  status/111122223333.json
        ▲   (relatório gerado pela skill)              ▲  (status, responsável, observação, histórico)
        │                                              │
  Ana, Bruno, Carla abrem a página           cada alteração = 1 commit com o token de quem mudou
```

- A página publicada não muda quando alguém marca um item. Muda só o JSON, numa branch separada, então não
  há deploy do Pages a cada clique e não passa por pull request.
- Quem está com o relatório aberto vê as mudanças dos outros em até 1 minuto, ou na hora ao voltar para a aba.
- A branch e o arquivo são criados na primeira gravação. A skill não precisa criar nada antes.

## Pré-requisitos

- **GitHub Enterprise** com Pages que exige login: no Enterprise Cloud, visibilidade Private no Pages; no Enterprise
  Server, instância em modo privado e "Public Pages" desligado (confirme com o admin). Site público **não deve ser
  usado**: o relatório lista as vulnerabilidades da conta.
- Repositório **privado ou interno**. A página se recusa a gravar status num repositório público.
- GitHub Enterprise Server ou Enterprise Cloud com residência de dados: funciona igual, informando o servidor
  da API (`--gh-api`, veja abaixo).

## 1. Repositório e Pages

1. Crie um repositório privado na organização, por exemplo `empresa/seguranca-aws`.
2. Em **Settings › Pages**: Source = branch `main`, pasta `/docs`; no Enterprise Cloud, **Visibility = Private**.
3. Se a organização tiver regras (rulesets) que exigem pull request em todas as branches, crie uma exceção
   para `audit-status`. Sem isso a gravação do status falha.
4. Confira antes de publicar qualquer relatório (token com Metadata: read e Pages: read):

```bash
GH_TOKEN=github_pat_... python3 scripts/gh_status.py check --repo empresa/seguranca-aws
# ok: repositório empresa/seguranca-aws: internal
# ok: GitHub Pages privado (só quem tem acesso de leitura ao repositório abre o site)
```

O comando sai com código 1 e a palavra `BLOQUEIO` se o repositório ou o Pages estiverem públicos. No Enterprise
Server a API não informa a visibilidade do Pages; o comando avisa para confirmar com o admin.

## 2. Gerar o relatório com a equipe ligada

```bash
export GH_TOKEN=github_pat_...   # leitura do repositório (Contents: read)
# com o site, a configuração vem do audit-site.json (docs/SITE.md):
python3 scripts/build_report.py audit-out/111122223333/20261215-120000 --site docs
# sem o site, informando direto:
python3 scripts/build_report.py audit-out/111122223333/20261215-120000 --gh-repo empresa/seguranca-aws --gh-api https://github.empresa.com.br/api/v3
```

- `--gh-repo` grava no relatório **onde** fica o status (repositório, branch `audit-status`, arquivo
  `status/<conta>.json`). O token **não** vai para o HTML.
- As próximas varreduras da mesma conta herdam a configuração: não precisa repetir `--gh-repo`.
- Antes de comparar com a varredura anterior, o build **lê** o JSON da equipe (só GET). Assim, um item marcado
  como Resolvido no GitHub que ainda aparece volta para Aberto, e um que sumiu é confirmado.
- Sem `GH_TOKEN` o build para e explica. Use `--no-gh-pull` para gerar mesmo assim (os itens marcados só no
  GitHub não serão reabertos nem confirmados nesta varredura).
- Opções: `--gh-branch`, `--gh-path`, `--gh-api`, e `--gh-off` para tirar a equipe do relatório.

## 3. Publicar

Use o site (`build_report.py --site docs` + `publish_site.py --site docs --check`), descrito em `docs/SITE.md`.
Publicar é uma decisão de quem opera a skill: a skill não faz commit nem push sozinha. A pasta `audit-out/`
(com `raw/` e o inventário) continua local.

## 4. Token de cada pessoa

Cada pessoa cria o próprio token e cola uma vez em **Progresso › Equipe**:

- Tipo **fine-grained**; Resource owner = a organização.
- Repository access = **Only select repositories** › `seguranca-aws`.
- Permissions › Repository › **Contents: Read and write** (Metadata: read entra sozinho).
- Expiração curta (por exemplo 90 dias).
- Se a organização exigir aprovação de tokens fine-grained, um admin aprova antes do primeiro uso.

O token fica só no navegador da pessoa (armazenamento local do domínio do Pages) e não vai para o HTML
baixado nem para o JSON. O nome do commit é o dono do token; o campo "Seu nome" é o que aparece no histórico.

## O que acontece em cada situação

| Situação | Comportamento |
|---|---|
| Primeira gravação | cria a branch `audit-status` a partir da branch padrão e o arquivo `status/<conta>.json` |
| Duas pessoas gravam ao mesmo tempo | a API recusa a segunda (sha mudou); a página relê, junta e grava de novo (até 6 tentativas) |
| Itens diferentes | as duas mudanças ficam |
| Mesmo item, campos diferentes (status × observação) | as duas mudanças ficam (junção por campo: status, responsável, observação) |
| Mesmo item, mesmo campo | vale a mais recente; as duas ficam no histórico |
| Leitura periódica | a cada 60 s com a aba visível, com `If-None-Match`; resposta 304 não consome o limite da API |
| Repositório público | não grava; o botão do cabeçalho mostra "GitHub bloqueado" |
| Token inválido, expirado ou sem permissão | o botão mostra "GitHub: falha"; o motivo aparece em Progresso |
| Sair com gravação pendente | o navegador pergunta antes de fechar a aba |

Limite da API: cada pessoa usa o próprio limite de 5.000 requisições por hora. A leitura de 60 s gasta no
máximo 60 por hora, e quase todas voltam 304.

## Cuidados

- O JSON traz recurso, problema, responsável e observação de cada item. **Não escreva segredos na observação.**
- O token fica no armazenamento local do domínio do Pages. Publique nesse Pages só relatórios gerados pela skill
  e não use em computador compartilhado (há o botão **Esquecer token**).
- A branch `audit-status` não deve ser apagada: ela é o histórico de quem mudou o quê (`git log` também serve
  de auditoria).

## Sem o Pages

O mesmo funciona com o HTML aberto direto do computador (arquivo local), desde que o navegador permita a chamada
à API do GitHub. Valide no primeiro uso; se o navegador bloquear, publique no Pages privado.
