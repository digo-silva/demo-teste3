# Caminhos de ataque: Correlação, Red Team e Blue Team (v4)

Todos os itens ficam em `attack_paths_rules.json` (regras) e `ai/attack_paths.json` (IA), diferenciados pelo campo `group`.

| `group` | O que é | Gerado por | Esquema |
|---|---|---|---|
| `correlation` (padrão) | Cadeia que junta achados na sequência de um atacante | `analyze.attack_paths_rules` e IA | `schemas/attack_path.schema.json` |
| `red` | Técnica de ataque possível com o que existe na conta, com ID do MITRE ATT&CK | `scripts/adversary.py` e IA | `schemas/attack_path.schema.json` |
| `blue` | Se a técnica seria detectada, como conter e recuperar | `scripts/adversary.py` (e alertas ativos do GuardDuty) | `schemas/blue_team.schema.json` |

**Nada é executado.** O campo `validate` descreve o teste que o time pode rodar numa janela autorizada (conta de teste
ou aprovação formal). A skill continua somente leitura.

## Ligação Red ↔ Blue
`Adversary.add_pair(red, detections, contain, recover, blue_validate)` cria o item Red e o item Blue com o mesmo `link`.
Em `analyze.assign_ids`, cada um ganha `pair` (id do outro). Na página, o selo **Detectável** leva de um ao outro.

## Detectabilidade
Cada detecção é `{control, signal, ok, status, alerts}`:
- `ok`: `true` ativo em todas as regiões envolvidas, `null` parcial, `false` inativo.
- `alerts=false`: o controle só registra (ex.: CloudTrail sem integração com CloudWatch Logs) e não conta como alerta.

`detectable`: **Sim** se todos os controles que alertam estão ativos; **Parcial** se algum está parcial ou só há registro;
**Não** se nada alertaria. Criticidade do Blue: Não = a do Red; Parcial = um nível abaixo; Sim = Baixa.

## Regras Red atuais (`Adversary.run`)
| Método | Técnica | Gatilho |
|---|---|---|
| `r_privesc` | T1098.001 / T1098.003 / T1648 / T1578.002 | Identidade não administradora com combinação de escalada em `ESCALATION` e `Resource: *` |
| `r_imds` | T1552.005 | `EC2.IMDSV1`, `EC2.LT_IMDSV1`, `ASG.LC_IMDSV1` |
| `r_keys` | T1078.004 | Chaves antigas, sem uso, da root ou usuário sem MFA |
| `r_secrets` | T1552.001 | Segredos em variáveis de ambiente, task definitions, parâmetros String, CodeBuild, Glue |
| `r_exfil_snap` | T1537 | Snapshot/AMI público ou bloqueio de acesso público desligado |
| `r_regions` | T1535 | Região sem trilha e sem GuardDuty |
| `r_public_vuln` | T1190 | CVE explorável (Inspector) com SSH aberto |
| `r_trust` | T1199 | Role de conta externa sem ExternalId |
| `incidents` | T1496 / T1110 / T1078.004 | Achado ativo do GuardDuty (vira item Blue `incident: true`, sem par Red) |

### Escalada de privilégio no IAM
`iam_principals()` lê `authorization` do `raw/iam.json` (políticas inline, gerenciadas pelo cliente e de grupo).
Administradores (AdministratorAccess ou `iam:*` + `ec2:*`) e roles de serviço da AWS são ignorados. `_allows` só considera
statements `Allow` com `Resource: *` (ou terminando em `*`). **Condition não é avaliada**: o card pede confirmação.
Para incluir um método novo, acrescente um item em `ESCALATION` (`need` = todas, `need_any` = pelo menos uma).

## Como acrescentar uma técnica
1. Escreva `r_<nome>(self)` em `adversary.py`: junte os achados com `self.get(...)` e chame `self.add_pair(...)` com
   `title`, `short`, `severity`, `likelihood`, `impact`, `technique=tech(id, nome, tática)`, `narrative`, `analysis`,
   `evidence`, `steps`, `components`, `mitigations`, `validate` e `detect_components`.
2. Detecções: `self.gd_det(tipos de achado, regiões[, plano])`, `self.ct_det(eventos, regiões)`, `self.det(controle, sinal, status)`.
3. Inclua o método em `run()`, plante o cenário no fixture e cubra em `test_13_red_blue`.
4. Use o ID e o nome oficial da técnica no MITRE ATT&CK; não invente IDs. Em `validate`, cite só ferramentas e técnicas que existem.

## IA (etapa 3)
A IA pode gravar itens `red` ou `blue` em `ai/attack_paths.json` (formato em `references/ai-output-schemas.md`).
`validate_ai.py` exige `technique` e `validate` em ambos, e `detections`/`contain` no Blue.
