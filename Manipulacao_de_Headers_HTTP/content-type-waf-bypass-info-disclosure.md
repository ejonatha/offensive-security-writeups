# O Perigo do MIME Sniffing e Vazamento de Stack Trace

**Visão Geral:** Este write-up explora as vulnerabilidades associadas ao processamento inadequado do cabeçalho `Content-Type` em APIs e às falhas estruturais no tratamento de exceções. Demonstra-se como a permissividade do *backend* (MIME Sniffing) pode permitir o Bypass de WAFs e como a injeção de *payloads* malformados resulta em *Information Disclosure* crítico através do vazamento de *Stack Traces*.

## 1. Entendendo a Vulnerabilidade

O cabeçalho HTTP `Content-Type` informa ao servidor qual o tipo de formato de dados (MIME type) está a ser enviado no corpo da requisição. 

**Vetor 1: MIME Sniffing (Content-Type Sniffing)**
Muitos Firewalls de Aplicação Web (WAFs) baseiam as suas regras de inspeção no cabeçalho `Content-Type`. Se um WAF for configurado para inspecionar profundamente apenas tráfego `application/json`, um atacante pode disfarçar um *payload* malicioso enviando-o com o cabeçalho `Content-Type: text/plain`. Se a aplicação de *backend* for excessivamente permissiva e tentar "adivinhar" o conteúdo real ignorando o cabeçalho (*MIME Sniffing*), ela processará o JSON malicioso que passou invisível pelo firewall.

**Vetor 2: Information Disclosure via Stack Trace**
Quando uma aplicação recebe um *payload* que o seu *parser* não consegue processar (como um JSON com sintaxe quebrada) e não possui um bloco global de tratamento de erros, a exceção "sobe" até o limite da *framework*. Isto obriga o servidor a retornar um Erro 500 (Internal Server Error) acompanhado do *Stack Trace* completo, revelando as bibliotecas, caminhos de diretórios e a arquitetura interna do servidor.

## 2. Cenários de Exploração (PoC)

Foram realizados dois testes distintos para evidenciar as discrepâncias de segurança em diferentes implementações de APIs.

### PoC 1: WAF Bypass via MIME Sniffing (Alvo: httpbin.org)
O objetivo era verificar se a API validava estritamente o cabeçalho antes de processar o corpo. Foi enviada uma requisição contendo um corpo em formato JSON estruturado, mas rotulado intencionalmente como texto simples.

```http
POST /post HTTP/1.1
Host: httpbin.org
Content-Type: text/plain

{
  "usuario": "admin",
  "acao": "leitura"
}
```

**Resultado:** O servidor `httpbin.org` processou o conteúdo perfeitamente como JSON, comprovando a prática de Content-Type Sniffing. Num cenário real, esta discrepância entre o que o WAF lê (texto) e o que a aplicação executa (JSON) abre portas para injeções severas.

### PoC 2: Vazamento de Infraestrutura (Alvo: JSONPlaceholder)
Em contraste, a API do `JSONPlaceholder` demonstrou ser estrita com o cabeçalho (ignorando o corpo se não for `application/json`). No entanto, testou-se a resiliência do seu parser injetando um JSON malformado ("lixo") com o cabeçalho correto.

```HTTP
POST /posts HTTP/1.1
Host: jsonplaceholder.typicode.com
Content-Type: application/json

{"title": "teste", "body": "lixo_aqui_sem_fechar_aspas_nem_chaves
```

**Resultado:** O parser falhou ao interpretar o payload corrompido. Devido à ausência de um mecanismo adequado de captura de exceções (try/catch), a aplicação "quebrou" retornando um erro HTTP 500 Internal Server Error. A resposta expôs o Stack Trace completo da aplicação, revelando especificamente o uso do framework Express e da biblioteca body-parser no backend.

```
HTTP/1.1 500 Internal Server Error
Content-Type: text/html; charset=utf-8

SyntaxError: Unexpected end of JSON input
    at JSON.parse (<anonymous>)
    at parse (/app/node_modules/body-parser/lib/types/json.js:89:19)
    at /app/node_modules/body-parser/lib/read.js:121:18
    ...
```

### 3. Impacto e Mitigação (Remediation)
A exposição de Stack Traces (CWE-209) acelera a fase de reconhecimento de um atacante, fornecendo o mapa exato de dependências para explorar vulnerabilidades conhecidas (CVEs) de versões específicas das bibliotecas utilizadas.

**Estratégias de Mitigação (Blue Team):**

1. **Validação Estrita no Backend (Mitigação Server-Side):** A proteção contra WAF Bypass não se faz com cabeçalhos HTTP, mas sim no código da aplicação. Os *middlewares* de *parsing* (como o `body-parser` no Express) devem ser configurados no modo estrito. O back-end deve rejeitar ativamente (`415 Unsupported Media Type`) o corpo da requisição se o cabeçalho `Content-Type` não corresponder exatamente ao formato esperado pela rota (ex: configurar o Express com `express.json({ type: 'application/json' })`).
2. **Prevenção de MIME Sniffing no Cliente (Defesa em Profundidade):** Adicionalmente, para proteger os navegadores dos utilizadores contra a execução de ficheiros camuflados entregues pelo servidor, deve ser implementado o cabeçalho de resposta: `X-Content-Type-Options: nosniff`.
3. **Tratamento Global de Erros (Middleware):** Nunca permitir que exceções brutas cheguem ao utilizador final. Deve ser implementado um *middleware* de tratamento de erros que intercete falhas de *parsing* e retorne uma mensagem genérica e segura (ex: `400 Bad Request - Invalid format`), ocultando a *stack* de execução.