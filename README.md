# SOC Automation Toolkit

<p>
   <img src="http://img.shields.io/static/v1?label=STATUS&message=CONCLU%C3%8DDO&color=GREEN&style=for-the-badge"/>
</p>

### Tópicos

- [Descrição do projeto](#descrição-do-projeto)

- [Funcionalidades](#funcionalidades)

- [Tecnologias utilizadas](#tecnologias-utilizadas)

- [Acesso ao projeto](#acesso-ao-projeto)

- [Abrir e executar o projeto](#abrir-e-executar-o-projeto)

- [Desenvolvedores](#desenvolvedores)

## Descrição do projeto

<p align="justify">
Toolkit modular de automação de SOC / Blue Team (SOAR) em Python desenvolvido para acelerar a triagem e resposta a incidentes de segurança. Consolida análise de logs com detecção de padrões de DoS, abertura automatizada de tickets no Freshservice, notificações de alerta via SMTP, integração com a API da Trend Micro Vision One (Workbench e Sandbox) e gestão de eventos/IOCs na plataforma MISP Threat Intelligence — com credenciais gerenciadas exclusivamente via variáveis de ambiente.
</p>

## Funcionalidades

:heavy_check_mark: `Análise de logs e detecção de DoS:` processa logs de acesso (`access.log`), identifica IPs suspeitos acima do limiar configurado e exporta relatórios JSON.

:heavy_check_mark: `Ticketing automatizado (Freshservice):` criação de tickets de incidentes de segurança via REST API v2.

:heavy_check_mark: `Notificações de alerta (SMTP):` envio automatizado de alertas de incidentes por e-mail com STARTTLS.

:heavy_check_mark: `Trend Micro Vision One:` listagem de alertas do Workbench, submissão de arquivos suspeitos para Sandbox e consulta de resultados.

:heavy_check_mark: `MISP Threat Intelligence:` listagem e criação de eventos/IOCs diretamente via API REST do MISP.

## Tecnologias utilizadas
<p>
<img align="center" alt="Renato-Python" height="30" width="40" src="https://raw.githubusercontent.com/devicons/devicon/master/icons/python/python-original.svg">
<img align="center" alt="Renato-Linux" height="30" width="40" src="https://cdn.jsdelivr.net/gh/devicons/devicon/icons/linux/linux-original.svg">
<img align="center" alt="Renato-Git" height="30" width="40" src="https://cdn.jsdelivr.net/gh/devicons/devicon/icons/git/git-original.svg">
</p>

## Acesso ao projeto

Você pode [acessar o código fonte do projeto](https://github.com/renthus/soc-automation-toolkit).

## Abrir e executar o projeto

```bash
git clone https://github.com/renthus/soc-automation-toolkit.git
cd soc-automation-toolkit
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Testar análise de logs e detecção de DoS imediatamente (offline)
python3 main.py logs --file samples/access.log --threshold 50
```

## Desenvolvedores
| [<img src="https://avatars.githubusercontent.com/u/49447595?v=4" width=115><br><sub>Renato Maldonado</sub>](https://github.com/renthus)
| :---: |
