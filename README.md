# Offensive Security Write-ups

Repositório central de estudos práticos, relatórios técnicos e provas de conceito em Segurança Ofensiva.

Sou estudante de Engenharia de Software (IFPB) com foco em entender a arquitetura de sistemas, protocolos de comunicação e a mecânica real das vulnerabilidades. Acredito que a defesa efetiva nasce da compreensão prática de como falhas lógicas e operacionais são encadeadas e, principalmente, de como mitigá-las na raiz, em código e arquitetura.

Aqui documento minhas análises de ponta a ponta: do reconhecimento e modelagem de ameaças à exploração, pivoteamento, pós-exploração e recomendações de correção.

## Áreas de Estudo e Ferramentas

* **Web & AppSec:** OWASP Top 10, manipulação de protocolos HTTP/APIs, bypass de filtros, controle de acesso e sessão.
* **Reconhecimento e Infraestrutura:** OSINT, enumeração de superfície de ataque, Threat Modeling, exploração de serviços e pivoteamento de rede.
* **Pós-Exploração e Ambientes Corporativos:** Escalação de privilégios (Linux/Windows), Active Directory e análise básica de aplicativos Android.
* **Ferramentas Principais:** Burp Suite, Nmap, Metasploit Framework, ffuf, Python e cURL.

## Estrutura do Repositório

### 1. Pacific Sec - Programa de Formação (2026)

Relatórios práticos desenvolvidos ao longo dos módulos de capacitação em segurança ofensiva, organizados seguindo o fluxo de um teste de intrusão:

| Módulo / Diretório | Alvo / Cenário | Principais Tópicos |
| :--- | :--- | :--- |
| [01-recon-threat-modeling-oceansec](./pacific-training/01-recon-threat-modeling-oceansec/) | OceanSec | OSINT, Google Dorks, vazamento de `.git`/PAT, forja de JWT, buckets S3, Terraform e modelagem de ameaças. |
| [02-web-pentest-atrium](./pacific-training/02-web-pentest-atrium/) | Atrium (SaaS) | SQL Injection em `ORDER BY` (SQLite), XSS com bypass de sanitização via entidades HTML e SSRF com bypass duplo de allowlist. |
| [03-oceansec-apk-static-analysis](./pacific-training/03-oceansec-apk-static-analysis/) | Aplicação Android | Análise estática, engenharia reversa e exploração em ambiente mobile. |
| [04-exploitation-pivoting-netdiag](./pacific-training/04-exploitation-pivoting-netdiag/) | Borda + Rede Interna | Shellshock (CVE-2014-6271), C2 via Meterpreter, pivoteamento SOCKS5, bypass de X-Forwarded-For e Command Injection. |
| [05-orion-privesc-lab](./pacific-training/05-orion-privesc-lab/) | Ambiente Windows | Enumeração local, coleta de credenciais e escalação de privilégios em Windows. |
| [06-atlas-privesc-lab](./pacific-training/06-atlas-privesc-lab/) | Ambiente Linux | Enumeração local e escalação de privilégios em sistemas Linux. |
| [07-ad-domain-compromise-lab](./pacific-training/07-ad-domain-compromise-lab/) | Active Directory | Enumeração de domínio, movimentação lateral e abuso de permissões em AD. |

### 2. PortSwigger Web Security Academy

Write-ups focados em fundamentos de AppSec e mecânica de protocolos web, agrupados em [portswigger-labs](./portswigger-labs/):

* **Falsificação de Solicitação (CSRF):** Bypass de validação baseada em `Referer`.
* **Injeção de Cabeçalho Host:** Password Reset Poisoning.
* **Manipulação de Headers HTTP:** MIME Sniffing, bypass de WAF e vazamento de stack trace.
* **Quebra de Controle de Acesso e Proxy:** Abuso de `X-Forwarded-For` e `X-Original-URL`.
* **Information Disclosure:** Identificação e exploração de exposições de dados sensíveis.
* **Web LLM Attacks:** *Excessive Agency*, Command Injection em APIs/*tool calling*, *Indirect Prompt Injection* e *Insecure Output Handling* (XSS).

## Aviso

Todo o material publicado neste repositório tem finalidade estritamente educacional e foi produzido em ambientes controlados e autorizados.

Contato via [LinkedIn](https://www.linkedin.com/in/erik-jonatha).
