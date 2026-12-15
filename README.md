# Monitoramento de Logs com Python

Projeto pessoal de estudo em Python voltado à leitura de arquivos de log e identificação de padrões associados a possíveis eventos de segurança.

O script percorre arquivos no diretório configurado, procura expressões predefinidas e registra as correspondências em um arquivo separado.

> **Status:** versão inicial/experimental. O projeto realiza uma varredura pontual dos arquivos; não é um agente de monitoramento em tempo real nem substitui uma plataforma SIEM.

## Funcionalidades implementadas

- Percorre recursivamente o diretório de logs configurado (atualmente `/var/log/`).
- Procura as expressões regulares definidas no código:
  - `failed login attempt`
  - `unauthorized access`
  - `malicious activity`
- Registra as linhas correspondentes em `monitor_log.log`.
- Remove sequências de controle ANSI das linhas registradas.
- Aplica escape HTML ao conteúdo registrado.
- Registra erros de leitura e problemas de acesso por meio do módulo `logging`.

## Tecnologias e bibliotecas

- Python 3
- Bibliotecas padrão: `os`, `re`, `logging` e `html`
- `pandas` e `numpy` estão importadas no código atual, embora não sejam utilizadas pela lógica implementada.

## Requisitos

- Python 3 instalado.
- Ambiente Linux com diretório de logs disponível.
- Permissão de leitura nos arquivos que serão analisados e permissão de escrita no diretório em que o script for executado.

O código atual importa `pandas` e `numpy`. Para executar essa versão sem alterar os imports, instale as dependências:

```bash
python3 -m pip install pandas numpy
```

## Como executar

Clone o repositório:

```bash
git clone https://github.com/Tony-120/Monitoramento-de-logs-Phyton-.git
cd Monitoramento-de-logs-Phyton-
```

Execute o arquivo Python atualmente presente no repositório:

```bash
python3 "Código"
```

O script utiliza `/var/log/` como diretório de origem e cria `monitor_log.log` no diretório de trabalho atual. Ajuste `log_path` no código caso queira analisar outro diretório.

Em sistemas Linux, a leitura de determinados arquivos em `/var/log/` pode exigir permissões elevadas. Prefira conceder apenas as permissões necessárias em vez de executar scripts desconhecidos como administrador.

## Limitações conhecidas

- A análise é executada uma vez por execução; não acompanha novas linhas em tempo real.
- Os padrões são fixos no código e a busca diferencia maiúsculas de minúsculas.
- A varredura recursiva tenta abrir todos os arquivos encontrados, o que pode incluir arquivos grandes, binários ou arquivos sem permissão de leitura.
- A validação atual de caminhos deve ser reforçada antes de utilizar o script em ambientes não confiáveis, especialmente para lidar com links simbólicos e limites de diretório.
- Não há ainda testes automatizados, configuração por linha de comando, saída estruturada ou mecanismo de deduplicação.

## Próximas melhorias

- Tornar diretório e padrões configuráveis.
- Validar caminhos com segurança e tratar links simbólicos.
- Filtrar arquivos binários e limitar tamanho/escopo da leitura.
- Implementar acompanhamento contínuo de logs (*tail/follow*).
- Adicionar testes automatizados e exemplos de logs.
- Permitir saída estruturada em JSON e classificação por severidade.

## Objetivo do projeto

Praticar fundamentos de Python aplicados à análise de logs e à identificação de indicadores que podem apoiar atividades de monitoramento e investigação de segurança.
