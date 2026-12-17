# Página do relatório (assets/report_template.html)

Arquivo único: CSS no `<style>`, dados em dois blocos JSON e JS puro (sem bibliotecas nem CDN). Funciona aberto
direto do disco (`file://`), no GitHub Pages, no S3 ou em qualquer servidor estático.

## Placeholders preenchidos pelo build_report.py
| Placeholder | Conteúdo |
|---|---|
| `__TITLE__` | título (`<title>` e `<h1>`) |
| `__DATA__` | bloco `<script id="audit-data" type="application/json">`: findings, exposure, gateways, graph, attack_paths, versions, runs, summaries, generated, tool_version, scan_date, previous_scan, scan_summary, history; v6: `sync` (equipe no GitHub), `site` (página dentro do site), `paths_raw`, `paths_groups` |
| `__STATUS__` | bloco `<script id="audit-status" type="application/json">`: progresso (ver `DATA-CONTRACTS.md`) |
Todo `<` é escapado como `<` no JSON, para evitar quebra de `<script>` e injeção. **Nunca** use `innerHTML` com dado sem `esc()`.

## Estrutura do JS (seções numeradas no código)
1. Dados e utilitários (`esc`, `el`, `css`, cores de criticidade `SEVC`, paleta categórica `CAT`)
2. **Progresso**: camadas, status (`STS`, `setStatus`, `setOwner`, `setNote`, `trackBox`), junção por campo (`mergeItem`), `persist`, equipe no GitHub (`ghStart`, `ghPull`, `ghPush`, `ghRenderState`), `saveHtmlWithProgress`
3. Ajuda contextual: dicionário `HELP` + popup `#helpPop`
4. Biblioteca de gráficos: `donut`, `gauge`, `ring`, `stackBars`, `sevRows`, `heatmap`, `colBars`, ícones `ICON`
5. Cabeçalho e abas (`TABS`, `renderHeader`)
6. Estado e filtros dos achados (`st`, `filtered`, `goFindings`); frameworks: objeto `FW` (sigla, nome, cor), `fwChips`, filtros `#fFw`/`#fCtrl` (`st.fw`, `st.ctrl`)
7. Visão geral (`renderOverview`)
8. Tabela de achados (`COLS`, `renderFindings`, CSV/JSON)
9. Painel de endpoints do API Gateway (`gatewayPanel`)
10. Caminhos de ataque: `GROUPS` (correlation, red, blue), `pathCard` (um layout por grupo; `memberTable` nos agrupados), `jumpTo` (selo Detectável → item par), `renderPaths` (20 por grupo, `pst.lim`)
11. **Correlações** (`computeGraph`, `drawGraph`, zoom/pan, `selectNode`)
12. Superfície exposta (`renderExposure`)
13. Versões (`renderVersions`)
14. Inventário e cobertura (`renderCoverage`)
15. Encerrados (`renderDone`; aba de id `done`)
16. Diálogo de progresso
17. `renderAll()`: re-renderiza tudo após qualquer marcação; depois dele, a troca de conta do site (`DATA.site`)

## Progresso (status)
Chaves: `f:` achado, `x:` exposição, `p:` caminho, `v:` versão. Carregamento e mescla (por campo, vence o mais recente; veja `DATA-CONTRACTS.md`):
1. bloco embutido no HTML (`audit-status`)
2. `localStorage` (chave `aws-audit-status:<contas>`)
3. `audit-status.json` na mesma pasta, só via http(s) e fora do site
4. GitHub (equipe): `DATA.sync` ou o diálogo; o token fica **só** no navegador (`aws-audit-settings.tokens[api]`) e nunca vai para o HTML baixado. Detalhes em `docs/GITHUB-SYNC.md`

Saídas: navegador (automático), **Baixar HTML com progresso** (copia `PRISTINE`, a página antes de renderizar, e troca o bloco de status),
exportar/importar `audit-status.json` e equipe no GitHub (GET → junção → PUT com `sha`; até 6 tentativas em conflito; leitura a cada 60 s com ETag).
Status: Aberto, Em andamento, Parado (abertos) e Resolvido, Cancelado, Falso positivo, Risco aceito (encerrados: `done:true`).
Itens encerrados saem das contagens e dos gráficos e aparecem na aba **Encerrados**. "Mostrar encerrados" os exibe riscados.

## Frameworks e Red/Blue na página
- Achados: coluna **Categoria e frameworks** (categoria + etiquetas). Etiqueta clicável filtra pelo framework; o detalhe lista cada controle com o porquê.
- Visão geral: `#barFw` (em aberto por framework) e `#barCtrl` (10 controles mais afetados), ambos clicáveis.
- Caminhos de ataque: botões `#grpChips` (Todos, Correlação, Red Team, Blue Team); cada grupo tem cabeçalho com `?`.
  Red mostra técnica (link MITRE), passos, componentes, "Quebrar a cadeia" e "Como validar". Blue mostra a tabela de
  detecções (Ativo/Parcial/Inativo), Lacuna, Fechar a lacuna, Conter, Recuperar e "Como validar a detecção".
- Cores dos grupos: Correlação `--accent`, Red `--s8`, Blue `--s1`, sempre com rótulo e ícone.

## Novidades da v5
- **Salvar no arquivo**: botão `#saveBtn` no cabeçalho. Usa a File System Access API (`showOpenFilePicker`, Chrome e Edge no
  computador): a pessoa escolhe o próprio HTML uma vez, o handle fica no IndexedDB (`aws-audit-files`) e `persist()` regrava o
  arquivo 0,7 s depois de cada marcação (`writeFile`). Antes de gravar, confere se o arquivo escolhido é este relatório
  (bloco `audit-data` e ids das contas). Sem suporte, o botão vira "Baixar com progresso". Estados: salvo, salvando,
  pedir permissão de novo, alterações só no navegador.
- **Histórico de ações** (`ST.log`), registrado por `logEv` em `setDone`, `setNote` e `setAccepted`; aparece no detalhe do achado
  e na aba Resolvidos.
- **Exceção aceita** no detalhe do achado (`setAccepted`).
- **Evolução por varredura** (`renderEvolution`) a partir de `DATA.history`.
- **Próximas ações** e **Ver como** na Visão geral (`applyPersona`, cartões com `data-v="exec gest aud"`).
- **Correlações em Fluxos** (`buildFlows`, `renderFlows`): DFS a partir dos nós de tier 0 seguindo as arestas; nós de tier 5
  (SG, IAM, certificado) entram como etiquetas da caixa de origem da aresta, exceto quando ligados direto a uma origem.
  Agrupamento por par origem e entrada; ordem pela pior criticidade. No celular as caixas empilham. O modo fica em
  `localStorage["audit-gmode"]`.
- `window.__audit` expõe funções para testes automatizados (`tests/smoke_browser.js`).

## Grafo (Correlações)
- Camadas fixas (`TIERS`) de cima para baixo; até 12 nós por linha (4 no celular), com quebra em sub-linhas.
- Ordenação por baricentro (2 passadas) para reduzir cruzamentos.
- Cor do nó = pior achado **em aberto**; contador vermelho = nº de achados em aberto; aresta vermelha = destino crítico/alto.
- Filtros: alcançável a partir das origens (BFS a partir do tier 0), só nós com achados, camada, busca (inclui vizinhos).
- Interação: arrastar (pan), roda/botões (zoom), clicar (seleciona e destaca a vizinhança; painel com achados e conexões).

## Regras visuais
Ver também `docs/DESIGN-AND-TEXT.md`.
- Cores de criticidade = paleta de status (crítica `--crit`, alta `--high`, média `--med`, baixa `--low`, info `--info`).
  Sempre com rótulo de texto ou ícone; nunca só a cor.
- Séries categóricas usam `--s1..--s8` na ordem fixa (validada para daltonismo). Acima de 7, agrupar em "Outras".
- Tema claro/escuro por variáveis CSS (`:root[data-theme="dark"]`). Após trocar o tema, chame `renderAll()`.
- Todo gráfico tem tooltip (`data-tip`) e, quando faz sentido, é clicável para filtrar os achados.
- Todo bloco e toda aba tem um `?` com texto em `HELP`.
- Celular (≤ 800px): cabeçalho não fixo e compacto, abas roláveis, grids em uma coluna, grafo com 4 nós por linha.

## Como adicionar uma aba
1. Inclua em `TABS` (`[chave, título, ícone]`) e crie `<section class="tab" id="tab-<chave>">` com a faixa `.lead` e o `?`.
2. Escreva `render<Nome>()` e chame-a em `renderAll()`.
3. Adicione os textos em `HELP` e o clique da aba em `tests/smoke_browser.js`.

## Novidades da v6
- **Status, responsável e observação** em achados, caminhos, superfície exposta, versões e Próximas ações (`stSel`, `trackBox`).
  Filtros `#fStatus` e `#fOwner`; card **Acompanhamento** na Visão geral; aba **Encerrados** com barras por status.
- **Equipe no GitHub**: botão do cabeçalho mostra Conectar, Sincronizando, Sincronizado HH:MM, falha ou bloqueado
  (repositório público). Aviso quando um colega muda algo (`applyRemote`). Não redesenha enquanto a pessoa digita (`safeRender`).
- **Site com várias contas** (`DATA.site`): "Todas as contas / conta" acima do título (`#acctNav`), lista lida de
  `<root>/contas.json` (só via http). Página central: `assets/portal_template.html`, gerada por `scripts/publish_site.py`
  com o mesmo `<style>` deste template.
- **Contas grandes**: caminhos agrupados (`p.grouped`, `p.members`, `memberTable`, 15 casos por vez); 20 cards por grupo;
  Fluxos com no máximo 6.000 combinações (`MAXF`) e 25 entradas por vez (`fpg`); Mapa com no máximo 400 nós (`MAPMAX`)
  e a opção "mostrar todos" (`#gAll`); adjacência em mapa (sem `find` dentro de laço).
- `window.__audit.gh` expõe `pull`, `push`, `start` e o estado da sincronização para os testes.
