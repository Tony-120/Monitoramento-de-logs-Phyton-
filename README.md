# Python Log Detector | SOC / Blue Team Lab

Projeto de portfólio em cibersegurança que evolui o script original de monitoramento de logs Linux para uma ferramenta de detecção defensiva, com alertas estruturados, correlação temporal e exemplos de integração com SIEM.

**Escopo:** laboratório local e autorizado. Não é um SIEM, EDR, agente de produção nem ferramenta de resposta automática.

## Como funciona

```mermaid
flowchart LR
    A[Logs locais autorizados] --> B[Leitura limitada e filtragem]
    B --> C[Regras literais e parser SSH]
    C --> D[Correlação por IP e arquivo]
    D --> E[Alertas JSON Lines]
    E -. integração de laboratório .-> F[Wazuh / SIEM]
```

| Regra | Detecção | Severidade padrão |
|---|---|---|
| LOG001 | Literal: failed login attempt | Média |
| LOG002 | Literal: unauthorized access | Média |
| LOG003 | Literal: malicious activity | Média |
| SSH001 | Falha de autenticação SSH com IP válido | Média |
| SSH002 | Cinco falhas SSH do mesmo IP no mesmo arquivo em cinco minutos | Alta |

SSH002 representa uma **hipótese** de brute force (MITRE ATT&CK T1110), não uma confirmação de ataque. O limiar e a janela podem ser configurados. O alerta de correlação é limitado a uma emissão por janela por grupo, sem bloquear IPs.

## Executar

Requisitos: Linux (ou WSL), Python 3.10+ e permissão de leitura na pasta autorizada. Não precisa de pacotes externos nem executar como administrador.

```bash
git clone https://github.com/Tony-120/Monitoramento-de-logs-Phyton-.git
cd Monitoramento-de-logs-Phyton-
python3 monitor.py --root examples
```

O exemplo é sintético e utiliza IPs reservados para documentação. Produz **7 alertas**: cinco SSH001, um SSH002 e um LOG002.

Para testar o modo contínuo, use uma pasta de laboratório e adicione linhas ao arquivo de exemplo em outro terminal:

```bash
python3 monitor.py --root examples --follow --interval 2
```

O modo contínuo lê desde o início na primeira passagem, acompanha novos dados por polling e preserva offsets na memória durante a execução. Encerre com Ctrl+C.

Outras opções:

```bash
python3 monitor.py --root examples --threshold 3 --window 120 --rules rules/default.json
python3 monitor.py --root examples --glob 'auth.log' --max-file-mib 16
python3 -m unittest discover -s tests -v
```

O arquivo original `Código` permanece como ponto de entrada compatível, com as mesmas opções do novo CLI. Execute `python3 "Código" --root examples`.

## Alertas e integração

O stdout contém uma linha JSON por evento; diagnósticos vão para stderr. Exemplo abreviado (dados sintéticos):

```json
{"schema":"python-log-detector/v1","rule_id":"SSH002","severity":"high","source":"auth.log","offset_bytes":486,"event_time":"2026-01-01T10:03:00+00:00","observed_at":"2026-01-01T10:03:01+00:00","src_ip":"192.0.2.10","mitre_technique":"T1110","count":5,"window_seconds":300,"first_event_time":"2026-01-01T10:01:00+00:00"}
```

`event_time` vem do log; `observed_at` é a hora da análise. O offset permite encontrar a linha original na mesma versão do arquivo. Não são publicados textos brutos, senhas ou nomes de usuários. IPs e caminhos ainda podem ser sensíveis: mantenha os alertas em local restrito.

- [Regra Sigma experimental](rules/ssh-burst.sigma.yml): identifica a saída JSON de SSH002, não os logs SSH brutos. O uso depende do mapeamento do backend escolhido.
- [Integração Wazuh 4.x](integrations/wazuh/README.md): configuração de ingestão JSON e exemplo de regras (pendente de validação em ambiente Wazuh).
- [Playbook de investigação](docs/incident-playbook.md): triagem e documentação de um evento suspeito.

## Melhorias de engenharia

- Configuração via CLI e arquivo JSON; correspondência literal sem regex arbitrária.
- Leitura com descritores de diretório, sem seguir links simbólicos internos; seleção de arquivos regulares, limite de arquivos/tamanho e linhas de até 16 KiB.
- Padrões sem distinção entre maiúsculas e minúsculas, remoção de sequências ANSI CSI, saída JSON e tratamento de falhas de leitura.
- Descarte de linhas com NUL ou UTF-8 inválido, sem interromper os demais arquivos.
- Estado de correlação limitado a 4.096 grupos; offsets de leitura para evitar reler linhas no modo contínuo.
- Testes automatizados com biblioteca padrão e dados sintéticos.

## Limitações e próximos passos

- Correlação apenas para mensagens SSH reconhecidas com timestamp ISO 8601 e fuso explícito, em ordem cronológica, por IP e arquivo. Syslog tradicional sem ano/fuso gera SSH001, mas não é correlacionado. Eventos de outras fontes não são correlacionados.
- Políticas de tamanho (64 MiB por arquivo por padrão) e quantidade (1.000 arquivos por varredura por padrão) podem reduzir cobertura; monitore stderr. Não lê journald binário, arquivos compactados ou Windows Event Log. Apenas linhas completas são processadas em modo contínuo.
- Estado não persistente: reinício reapresenta eventos; a rotação por troca de inode ou truncamento detectado é tratada, mas copytruncate com crescimento rápido ou rotações entre polls podem causar perdas ou duplicatas. Não há garantia de entrega exatamente uma vez.
- Controles de leitura reduzem riscos comuns, mas não constituem sandbox para diretórios hostis; use fontes e permissões controladas. Não execute com root.
- Wazuh e Sigma são exemplos de integração, ainda não validados em instâncias reais. Próximos passos: laboratório SIEM, mapeamento de outros logs, armazenamento de checkpoints, métricas de falsos positivos e validação de regras em ambiente isolado.

## Referências

- [MITRE ATT&CK — Brute Force (T1110)](https://attack.mitre.org/techniques/T1110/)
- [Wazuh — coleta de arquivos](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
- [Wazuh — decodificador JSON](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html)
- [Sigma — especificação de regras](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html)
