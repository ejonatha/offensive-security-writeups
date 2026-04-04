# 🛡️ Web Security & AppSec Write-ups

Bem-vindo ao meu repositório central de pesquisas e explorações em Segurança de Aplicações Web (AppSec). 

Sou um estudante de Engenharia de Software com foco em entender a arquitetura web, protocolos de comunicação (HTTP/HTTPS) e a mecânica interna das vulnerabilidades. Acredito que a melhor defesa (Blue Team) nasce da compreensão profunda de como as aplicações são arquitetadas e de como as falhas lógicas são exploradas na prática.

Neste repositório, documento minhas provas de conceito (PoCs), engenharias reversas de falhas e, o mais importante, **como mitigar essas vulnerabilidades a nível de código e arquitetura de servidores**.

## 🛠️ Stack & Foco de Estudo
* **Análise de Protocolos:** HTTP, manipulação de Proxies e Cabeçalhos (XFF, Host, Referer).
* **Segurança de APIs e Back-end:** Tratamento de erros, MIME Sniffing, validações de estado e sessão.
* **Ferramentas:** Burp Suite, Python (Fuzzing/Automação), cURL.



## 📂 Índice de Vulnerabilidades (Write-ups)

Aqui estão as análises detalhadas, organizadas por categoria de vulnerabilidade:

### 📍 Falsificação de Solicitação (CSRF)
* [Bypassing Referer-based CSRF Defenses](./Falsificacao_de_Solicitacao_(CSRF)/bypassing-referer-validation.md) - *Bypass de validação via remoção de cabeçalho e injeção de domínios maliciosos.*

### 📍 Injeção de Cabeçalho Host
* [Password Reset Poisoning](./Injecao_de_Cabecalho_Host/password-reset-poisoning.md) - *Explorando a confiança cega no cabeçalho Host para assumir o controle de contas.*

### 📍 Manipulação de Headers HTTP
* [O Perigo do MIME Sniffing e Vazamento de Stack Trace](./Manipulacao_de_Headers_HTTP/content-type-waf-bypass-info-disclosure.md) - *Como falhas no Content-Type permitem Bypass de WAF e Information Disclosure.*

### 📍 Quebra de Controle de Acesso e Proxy
* [Proxy Headers & Access Control Bypass](./Quebra_de_Controle_de_Acesso_e_Proxy/proxy-headers-access-bypass.md) - *Contorno de bloqueio de IP via X-Forwarded-For e reescrita de rotas com X-Original-URL.*

---
*Construindo segurança desde a base. Conecte-se comigo no [LinkedIn](https://www.linkedin.com/in/erik-jonatha).*
