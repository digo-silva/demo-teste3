# Testes (harness)

## Rodar
```bash
python3 tests/run_tests.py          # unidade + pipeline completo numa conta AWS falsa (≈3 s, sem rede)
python3 tests/run_tests.py -v       # verboso
KEEP_TMP=1 python3 tests/run_tests.py   # mantém a pasta da execução de teste (para regenerar a demo)
```
Smoke de navegador (roda automaticamente se Node + Playwright estiverem instalados; senão é pulado):
```bash
npm i -D playwright && npx playwright install chromium     # uma vez
node tests/smoke_browser.js caminho/relatorio.html          # 0 = ok · 1 = falha · 3 = indisponível
# variáveis opcionais: PLAYWRIGHT_MODULE=/caminho/playwright-core  CHROMIUM_PATH=/caminho/chrome
```

## Peças
| Arquivo | Papel |
|---|---|
| `tests/stub/boto3`, `tests/stub/botocore` | Substitutos mínimos do boto3: devolvem as respostas do fixture (`FAKE_AWS=fixture.json`) |
| `tests/fixtures/make_fixture.py` | Conta falsa `111122223333` (empresa-prod) com ~60 problemas plantados; datas **relativas a hoje** (não envelhece) |
| `tests/run_tests.py` | Testes de helpers, contratos (`schemas/`), regras esperadas, API Gateway, grafo, caminhos, validador da IA, build e progresso |
| `tests/smoke_browser.js` | Abre todas as abas, muda um status, recarrega, confere persistência e ajuda, e falha com qualquer erro de JS |
| `tests/smoke_github.js` | v6: duas pessoas com um GitHub simulado (nada sai da máquina) |
| `tests/smoke_site.js` | v6: central e troca de conta servidas por HTTP, conta grande |

## Formato do fixture
`{"<servico>.<operacao>[@<regiao>]": resposta}`, com:
- `{"__error__": "Codigo"}` para simular erro da API;
- `{"__by__": "Parametro", "<valor>": resposta, "__default__": resposta}` para respostas por parâmetro.
Sem `@regiao`, a resposta vale para todas as regiões. Operações não cadastradas devolvem `{}`.

## Ao mudar algo
- **Regra nova:** plante o cenário no fixture e adicione o `check_id` em `EXPECTED_CHECKS`.
- **Campo novo em saída:** atualize o schema em `schemas/` (os testes validam todos os itens).
- **Datas:** use `D(dias)` no fixture (ex.: `D(-30)` = 30 dias atrás), nunca uma data fixa.
- **Página:** rode o smoke test e confira manualmente em 390px de largura.

## O que os testes NÃO cobrem
Formatos reais de resposta da AWS (o stub devolve o que o fixture manda). Ao adicionar coletores, confira os nomes de campos
na documentação do boto3 e, se possível, valide numa conta de laboratório antes de usar em produção.

## Testes da v4
- `test_07_attack_paths`: os 3 grupos existem, cada item segue o esquema do seu grupo e todo Red tem par Blue.
- `test_12_frameworks`: no máximo 5% dos achados sem framework; siglas válidas; regras específicas (OWASP A01 em `APIGW.NO_AUTH`, ISO A.8.5 em `IAM.USER_NO_MFA`).
- `test_13_red_blue`: escalada de privilégio de `suporte.n1` e `ci-runner` (fixture), administrador não aparece como escalada, ids únicos, incidente do GuardDuty e região sem visibilidade.

## Testes da v5
- `test_14_ids_ignore_problem_text`: o id do achado é `sha1(conta|check|região|recurso)`, sem o texto do problema.
- `test_15_continuity_between_scans`: gera o relatório da conta, injeta marcações, gera de novo com uma segunda varredura
  alterada e confere confirmado, reaberto, exceção aceita, "sumiu", "novo", histórico com 2 varreduras e o `-anterior.html`.
- `test_16_ui_text_style`: ajudas sem travessão e sem "(s)"; template sem degradê e sem emoji de comemoração.
- `smoke_browser.js` também desenha o modo Fluxos e testa "Salvar no arquivo" com o seletor de arquivos simulado.

## Demo com duas varreduras
1. `KEEP_TMP=1 python3 tests/run_tests.py` e use a execução mantida como varredura 1 (pasta `<AAAAMMDD-HHMMSS>`).
2. Gere o relatório sem `--out`, marque itens na página (ou injete um `audit-status`) e salve no arquivo.
3. Copie a pasta da execução para um timestamp posterior, remova e acrescente achados em `findings.json` e gere de novo.
4. Copie o relatório resultante para `examples/demo-relatorio-seguranca-aws.html`.

## Testes da v6
- `test_15` (ampliado): Falso positivo não reabre; Resolvido reabre com `status: "open"`.
- `test_17_github_team_status`: servidor falso local da API do GitHub. `gh_status.check` (Pages público bloqueia), build sem
  token para e explica, build com token lê o status (só GET), embute `sync` sem o token, herda a configuração na varredura
  seguinte, reabre o que foi resolvido no GitHub e ainda aparece, e `--gh-off` remove a configuração.
- `test_18_merge_by_field`: status de uma pessoa e observação de outra no mesmo item ficam os dois, em qualquer ordem.
- `test_19_browser_github_team` (`smoke_github.js`): criação da branch e do arquivo na primeira gravação, outra pessoa lê,
  gravação simultânea com conflito de sha, junção por campo, leitura periódica com 304, commits no nome de cada um, token
  fora do JSON, repositório público bloqueado.
- `test_20_site_many_accounts`: três contas no site (produto/ambiente pelo `audit-site.json` e pelo alias), a central não
  apaga contas, continuidade usando só o relatório publicado, `-anterior.html` fora do site, token no `audit-site.json` recusado,
  conta com 600 caminhos da mesma regra agrupada.
- `test_21_group_paths`: agrupamento por padrão e por técnica, caminhos da IA intactos, herança de status e `pair` entre grupos.
- `test_22_browser_site` (`smoke_site.js`): servidor HTTP local, central com 3 contas, lista suspensa nas duas direções,
  casos paginados, aviso de limite no mapa, tempo das abas.
