# Frameworks de segurança (v4)

Cada achado recebe `frameworks`: a lista de controles que ele afeta em cinco referências. Código em `scripts/frameworks.py`.

| Sigla | Framework | Unidade usada | Observação |
|---|---|---|---|
| `ZT` | Zero Trust | Pilar: Identidade, Dispositivos, Redes, Aplicações, Dados, Visibilidade, Governança | Pilares do modelo de maturidade Zero Trust da CISA |
| `DEP` | Defesa em profundidade e hardening | Camada: Borda, Rede, Computação, Aplicação, Dados, Identidade, Detecção, Recuperação, ou `Hardening` | `Hardening` = endurecimento de configuração (CIS) |
| `NIST` | NIST CSF 2.0 | Subcategoria (ex.: `PR.AA-05`) | Govern (GV) depende de processo; fica fora do alcance técnico |
| `ISO` | ISO/IEC 27001:2022 | Controle do Anexo A (ex.: `A.8.24`) | Principalmente o tema 8 (tecnológico) |
| `OWASP` | OWASP Top 10:2025 | Categoria (ex.: `A01`) | Só achados ligados a aplicação, API e borda |

Formato no achado:
```json
"frameworks": [{"fw": "NIST", "ctrl": "PR.DS-01", "name": "Confidencialidade e integridade de dados em repouso",
                "why": "Dados em repouso sem proteção de confidencialidade."}]
```

## Como o mapeamento é feito
1. `CATEGORY`: padrão pela categoria do achado (as 13 categorias). Ex.: "Criptografia em repouso" → ZT Dados, DEP Dados, NIST PR.DS-01, ISO A.8.24.
2. `RULES`: regex no `check_id` que **acrescenta ou substitui** (para o mesmo `fw`) entradas mais específicas.
   Ex.: `IAM.USER_NO_MFA` troca NIST para `PR.AA-03` e ISO para `A.8.5` e acrescenta OWASP `A07`.
3. `NAMES`: nome curto de cada controle, exibido na página. **Todo controle usado em CATEGORY/RULES precisa estar em NAMES.**
4. `map_finding(f)` junta tudo sem repetir `fw+ctrl` e ordena por framework. `apply(findings)` preenche todos.

`analyze.py` chama `map_frameworks` antes de `assign_ids`. `build_report.py` também mapeia achados da IA e de execuções antigas que não têm o campo.

## Regras de escrita
- `why` explica, em uma frase, **por que este achado afeta este controle**. Não repita o nome do controle.
- É evidência técnica para a avaliação do controle, **nunca** um parecer de conformidade. Não escreva "não conforme".
- OWASP só entra quando o achado está no caminho de uma aplicação (API Gateway, CloudFront, ELB, Lambda URL, Cognito, S3 público, segredos, imagens).
- Não invente códigos. Se não tiver certeza do código exato de um controle, use o mapeamento da categoria.

## Como evoluir
- **Novo check:** se a categoria já descreve bem, nada a fazer. Se não, acrescente uma entrada em `RULES`.
- **Novo framework** (ex.: CIS AWS Foundations, PCI DSS): acrescente a sigla em `FW_LABEL`/`FW_ORDER`, os nomes em `NAMES`,
  as entradas em `CATEGORY`/`RULES`, o enum em `schemas/finding.schema.json`, o objeto `FW` no template (sigla, nome e cor
  `--s1..--s8` ainda livre) e o texto de ajuda `fw-overview`. Atualize `test_12_frameworks`.
- **Mudança de versão de um framework** (ex.: OWASP Top 10 nova): revise `NAMES` e as regras com aquele `fw`, e registre no CHANGELOG.
