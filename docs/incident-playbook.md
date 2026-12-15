# Playbook de triagem — SSH002

**Hipótese:** repetidas falhas de autenticação SSH da mesma origem, no mesmo arquivo, podem indicar tentativa de adivinhação de credenciais (MITRE ATT&CK T1110). Não é evidência conclusiva de invasão.

## Exercício usando logs sintéticos

1. Execute o detector com `--root examples`. A quinta falha de 192.0.2.10, às 10:03 UTC, cruza o limiar padrão de cinco falhas em cinco minutos.
2. Registre o identificador SSH002, IP, fonte, offset e intervalo de eventos. Correlacione com os logs originais autorizados; não divulgue dados reais no GitHub.
3. Verifique se houve autenticação bem-sucedida após as falhas, se a origem é esperada, se há outros hosts envolvidos e se o usuário possui atividade legítima conhecida.
4. Classifique o resultado: falso positivo, investigação necessária ou incidente confirmado; registre justificativa e evidências.
5. Em incidente confirmado, acione o responsável pelo ambiente. Avalie bloqueio autorizado e temporário, revisão de sessões e credenciais, e preservação das evidências. Evite ações automáticas sem aprovação.
6. Ajuste o limiar/testes com base nos falsos positivos observados. Documente a alteração.

**Resultado esperado do exercício:** cinco alertas SSH001, um SSH002 e um LOG002. Nenhuma autenticação bem-sucedida da origem suspeita é mostrada no conjunto de teste; não há comprovação de comprometimento.
