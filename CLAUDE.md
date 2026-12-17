# Instruções do projeto

Leia e siga **[AGENTS.md](AGENTS.md)**: ele é o ponto de entrada único (harness) para executar a auditoria ou para corrigir/evoluir esta skill.
Resumo: somente leitura na AWS; nunca crie HTML próprio (a página sai de `scripts/build_report.py`); rode `python3 tests/run_tests.py` antes e depois de qualquer mudança; documente em `CHANGELOG-vX.md`.
