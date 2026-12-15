# Ingestão em Wazuh 4.x (exemplo de laboratório)

Os arquivos XML são exemplos para revisão e teste; não instalados nem executados em um Wazuh neste projeto.

1. Execute o detector em uma máquina Linux autorizada. Crie uma pasta de saída privada fora da raiz dos logs monitorados. Use `umask 077` e redirecione stdout para `alerts.jsonl`. Por exemplo, em um diretório de laboratório:
   ```sh
   mkdir -p "$HOME/python-log-detector-output"
   chmod 700 "$HOME/python-log-detector-output"
   umask 077
   python3 monitor.py --root examples > "$HOME/python-log-detector-output/alerts.jsonl"
   ```
2. Adapte o caminho absoluto em [localfile.xml](localfile.xml) e faça o Wazuh Agent ler esse arquivo pelo mecanismo documentado de coleta JSON. Conceda somente leitura necessária ao agente.
3. Revise [local_rules.xml](local_rules.xml) no Manager: confirme disponibilidade dos IDs e adicione as regras ao local apropriado de regras customizadas da sua versão. Não substitua arquivos de configuração existentes.
4. Teste uma linha JSON SSH002 com `wazuh-logtest` no laboratório. Confirme o decoder, os campos e a regra 110102 (nível 10) antes de habilitar a coleta. Para SSH001, a regra esperada é 110101 (nível 5).
5. Valide a coleta de uma nova linha no dashboard e compare com a saída do detector. Registre o resultado, versões utilizadas e falsos positivos.

Consulte a [documentação de coleta](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html), de [decodificação JSON](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html) e de [logtest](https://documentation.wazuh.com/current/user-manual/reference/tools/wazuh-logtest.html). A regra Sigma incluída é separada e depende do backend de conversão, não é instalada diretamente por esses XML.
