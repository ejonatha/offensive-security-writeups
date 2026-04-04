# Bypassing Referer-based CSRF Defenses

**Visão Geral:** Este write-up documenta a exploração de vulnerabilidades CSRF (Cross-Site Request Forgery) em aplicações que dependem de forma falha do cabeçalho `Referer` para validação de origem. Demonstra-se o bypass através da remoção total do cabeçalho e da injeção de domínios em validações fracas de string.

## 1. Entendendo a Vulnerabilidade

O cabeçalho Referer (erroneamente escrito nas documentações oficiais) tem como objetivo referenciar o domínio do qual uma requisição para o recurso atual foi originada. Fragmentos de URL e informações de usuário não são inclusos.

A falsificação de solicitação entre sites (CSRF) é uma vulnerabilidade que permite a um atacante induzir um usuário vítima a realizar uma ação involuntária. Para que um ataque CSRF seja possível, são necessárias as seguintes condições:
1. Uma ação relevante.
2. Gerenciamento de sessões baseado em cookie.
3. Não deve haver parâmetros imprevisíveis na requisição da ação.

Uma das formas de uma aplicação se defender de ataques CSRF é usando o cabeçalho referer, ignorando solicitações vindas de fora dos "muros" da aplicação. Porém, depender exclusivamente do cabeçalho referer ainda deixa a aplicação fragilizada.

## 2. Cenários de Teste

* **Hipótese A (Validação pela presença):** Caso o backend valide apenas se o cabeçalho referer estiver presente, basta removê-lo. Isso pode ser feito adicionando a tag `<meta name="referrer" content="never">` no exploit, ou enviando o cabeçalho `Referrer-policy: no-referrer` na resposta que entrega o exploit.
* **Hipótese B (Validação fraca de string):** Caso o backend valide o cabeçalho referer de forma fraca (ex: aceitar `alvo.com` dentro de `alvo.com.atacante.net`), basta garantir que o domínio do site alvo esteja presente no domínio do atacante, seja como subdomínio, string de consulta ou caminho da URL.

## 3. Passo a Passo da Exploração (PoC)

### Bypass por remoção da linha (Lab 1)
Ao analisar a funcionalidade de "Update email", confirmou-se que a ação atendia aos critérios do CSRF e utilizava o cabeçalho referer para validação. Ao manipular o referer para um valor qualquer, o servidor retornou erro. No entanto, ao remover o cabeçalho completamente, a requisição foi aceita e o e-mail alterado.

```
POST /my-account/change-email HTTP/2
Host: 0a0d009904d6ab6c80e55dda005b005e.web-security-academy.net
Cookie: session=EqF86NijmlmszlvWBNIUMqDtvMgCjlKi
Content-Type: application/x-www-form-urlencoded
Origin: https://0a0d009904d6ab6c80e55dda005b005e.web-security-academy.net

email=teste%40teste
```

O exploit foi construído para forçar o navegador a não referenciar a página maliciosa usando políticas de referrer:

![Exploit Lab 1](./images/exploit-lab1.png)

### Bypass por injeção de domínio malicioso (Lab 2)
Neste cenário, a aplicação bloqueava requisições sem o cabeçalho referer. No entanto, ao injetar o domínio do site vulnerável como um valor arbitrário (ex: subdomínio ou path), a requisição foi aceita. 

![Bypass de injeção de domínio](./images/csrf-lab2-fuzzing.png)

> **Nota do Investigador**: A imagem acima demonstra a etapa de Fuzzing (sondagem). Embora o servidor tenha aceite o cabeçalho Referer com o domínio `teste.net` posicionado como um subdomínio do alvo, esta configuração serve apenas para validar que o filtro do backend é permissivo e baseado numa correspondência fraca de string (falha de regex).

> Na prática, um atacante não detém o controlo sobre os DNS do domínio alvo para criar subdomínios legítimos. O exploit real inverte esta lógica, utilizando o domínio alvo como um subdomínio, caminho ou query string dentro de um domínio controlado pelo atacante (ex: https://alvo.com.atacante.net ou https://atacante.net/alvo.com). Esta técnica garante que o navegador da vítima envie um cabeçalho que contenha a string esperada pelo servidor vulnerável, permitindo a execução bem-sucedida do ataque.

A aplicação demonstrou uma validação fraca, baseando-se apenas na presença do domínio alvo em qualquer lugar do referer, tratando `teste.net.alvo.com` da mesma forma que `alvo.com`. O exploit foi hospedado em um caminho que possuía o mesmo nome do domínio do site alvo, usando `Referrer-policy: unsafe-url` para garantir o envio do caminho.

![Exploit Lab 2](./images/exploit-lab2.png)

## 4. Comportamento Observado

Em ambos os laboratórios, ao hospedar os exploits e forçar o acesso da vítima, a requisição forjada foi enviada com sucesso para o site vulnerável. O servidor processou as requisições, retornou status `302 Found` (redirecionando o fluxo) e as credenciais foram comprometidas.

## 5. Impacto e Mitigação (Remediation)

É um erro crítico usar unicamente o cabeçalho Referer para mitigar ataques CSRF. Validações baseadas neste cabeçalho devem atuar apenas como defesa em profundidade (secundárias).

**Falhas identificadas:**
* **Permitir requisições sem Referer:** A aplicação deve bloquear solicitações que não apresentam o cabeçalho Referer ou Origin, conforme recomendação da OWASP.
* **Validação fraca (Regex falho):** Avaliar apenas a presença da string de domínio permite bypass por subdomínios ou caminhos manipulados. A validação deve ser rigorosa e considerar o delimitador final de origem (a barra `/`).

**Correções Estruturais Recomendadas:**
1.  **Tokens CSRF:** Implementar valores únicos, secretos e imprevisíveis gerados no backend, exigidos nas solicitações sensíveis, para quebrar a previsibilidade do ataque.
2.  **SameSite Cookies:** Configurar os cookies de sessão com atributos SameSite (Lax ou Strict) para impedir que o navegador anexe os cookies de autenticação em solicitações originadas de domínios de terceiros.