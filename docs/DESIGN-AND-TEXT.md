# Design, texto e UX da página (v5)

Regras para quem mexe em `assets/report_template.html` ou escreve texto que aparece na página (ajudas, problemas,
correções, resumo da etapa 3). O objetivo é uma página que pareça feita com cuidado, não gerada por IA.

## Visual
- **Sem**: degradê (`linear-gradient`, `radial-gradient`), sombra, brilho, emoji, ícone dentro de quadrado colorido,
  faixa colorida grossa na lateral de cards, título em maiúsculas com espaçamento largo, rótulo acima de cada título.
- **Superfícies**: fundo neutro levemente quente (`--bg`), cards brancos com borda de 1 px (`--line`), raio de 8 px.
- **Cor**: um único azul de destaque (`--accent`). Cor forte só para criticidade (`--crit`, `--high`, `--med`, `--low`,
  `--info`) e para séries de dados (`--s1..--s8`, nessa ordem). Nunca use cor como único sinal: sempre com rótulo.
- **Tipografia**: fonte do sistema; títulos de bloco em frase normal, peso 600, 14 px; números com `tabular-nums`;
  recursos e ids em monoespaçada.
- **Botões**: no máximo um botão cheio por área. Escolhas entre opções usam o controle segmentado (`.segctl`).
- **Abas**: texto com sublinhado na ativa, sem ícone.
- **Grafo**: códigos curtos (NET, DNS, LB, API, VM, FN, DB, S3, SG, IAM, TLS) no lugar de emoji.
- **Tema escuro**: mesmos tokens em `:root[data-theme="dark"]`; teste os dois.
- **Celular** (390 px): cabeçalho não fixo, abas roláveis, uma coluna, fluxos das Correlações empilhados.

## Texto
Base: o guia "Signs of AI writing" da Wikipédia (em inglês) e análises de escrita de modelos.
- Frases curtas e concretas, com número e nome sempre que houver. Voz ativa.
- **Sem** travessão para encadear ideias, "não é X, é Y", listas de três só pelo ritmo, adjetivos de efeito
  ("crucial", "robusto", "abrangente"), frases de fechamento genéricas, negrito espalhado e rótulo em negrito com
  dois-pontos abrindo parágrafo.
- **Plural de verdade**: `${n===1?"item":"itens"}`, nunca "item(ns)" ou "resolvido(s)".
- Uma afirmação só quando o dado sustenta. Ex.: "concentra" só quando o serviço passa de 30% dos críticos e altos.
- Nomes padronizados: "Versões e CVEs", "Inventário e cobertura", "Encerrados" (v6; antes "Resolvidos"), "e" em vez de "&".
- Status (v6), sempre com estes nomes: Aberto, Em andamento, Parado, Resolvido, Cancelado, Falso positivo, Risco aceito.
  "Resolvido" é um dos status; para o conjunto dos quatro que fecham o item, use "encerrado".
- A faixa no topo de cada aba é uma frase. Detalhes vão para o `?`.
- `test_16_ui_text_style` falha se aparecer travessão ou "(s)" nas ajudas, ou degradê no template.

## UX
| Modelo | Decisão na página |
|---|---|
| Design Centrado no Usuário | Seletor "Ver como": Execução (quem corrige), Gestão (quem acompanha), Auditoria (quem audita) |
| Lean UX | Hipóteses medidas pelo `log` do progresso: tempo até a primeira marcação; críticas zeradas em 7 dias |
| Design Thinking | Problema definido: "abro, vejo centenas de itens e não sei por onde começar" |
| Fogg (B = MAP) | Motivação: "Em destaque". Habilidade: correção visível, um clique e "Copiar para ticket". Gatilho: "Próximas ações" no topo |
| Modelo Gancho | Ação: marcar. Recompensa: o próximo item entra, a barra anda, aviso quando as críticas zeram. Investimento: notas, exceções e histórico que passam para o próximo relatório |

Não use pontuação, ranking ou sequência de dias: o objetivo é corrigir, não usar a página.

## Ferramentas de revisão (fora da skill)
- Hallmark (`sloplint.mjs --render` ou `/hallmark audit`) e Unslop (`/unslop`) servem para auditar a demo a cada versão.
- Astryx exigiria React com build; não combina com o arquivo único offline.
- Hairline é uma biblioteca de ilustrações para estados vazios; se usar, copie o SVG para dentro do template.
