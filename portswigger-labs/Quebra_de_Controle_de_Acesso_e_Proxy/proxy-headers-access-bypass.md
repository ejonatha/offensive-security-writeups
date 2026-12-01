# Proxy Headers & Access Control Bypass

**Visão Geral:** Este write-up explora as vulnerabilidades arquiteturais que surgem quando servidores back-end confiam cegamente em cabeçalhos HTTP injetados pelo cliente. São demonstrados dois cenários de exploração: o contorno de restrições de IP (Rate Limiting) através do cabeçalho `X-Forwarded-For` e o bypass de roteamento restrito utilizando o cabeçalho `X-Original-URL`.

## 1. Entendendo a Vulnerabilidade

Proxies são servidores intermediários (como proxies reversos, WAFs e Balanceadores de Carga) que atuam entre o cliente e o servidor de back-end. Para manter o contexto da requisição original através dessa rede de intermediários, utilizam-se cabeçalhos específicos:

* **X-Forwarded-For (XFF) / Forwarded:** Informam o IP real do cliente. O `X-Forwarded-For` carrega uma lista de IPs, onde o valor mais à esquerda representa o cliente original e os subsequentes representam os proxies no caminho.
* **X-Original-URL / X-Rewrite-URL:** Utilizados para reescrever o path (caminho) original da requisição, atuando como um roteador interno antes da aplicação processar a chamada.

A falha raiz ocorre quando o servidor back-end confia nos valores presentes nestes cabeçalhos sem verificar se eles foram legitimamente anexados por um proxy confiável interno ou se foram forjados diretamente pelo cliente na internet.

## 2. Cenários de Teste

* **Hipótese A (Bypass de Rate Limiting):** Se o servidor aplica bloqueios de força bruta (brute-force) baseando-se no IP de origem, é possível injetar uma lista de IPs dinâmicos no cabeçalho XFF para mascarar a origem e contornar o bloqueio?
* **Hipótese B (Bypass de Roteamento Front-end):** Se um proxy de front-end bloqueia o acesso à rota `/admin`, mas o back-end processa reescritas de URL, enviar um `GET /` genérico (permitido) contendo o cabeçalho `X-Original-URL: /admin` forçaria o back-end a entregar a página restrita?

## 3. Passo a Passo da Exploração (PoC)

### PoC Lab 1: Bypass de bloqueio de IP via X-Forwarded-For
O objetivo consistia em realizar um ataque de força bruta num painel de login. A aplicação possuía um mecanismo de defesa que bloqueava o IP após três tentativas incorretas consecutivas.

![Bloqueio de IP após tentativas limitadas](./images/rate-limiting.png)

Para contornar o bloqueio, a requisição foi interceptada e o cabeçalho `X-Forwarded-For` foi adicionado com um IP arbitrário forjado. Isso enganou a aplicação, fazendo-a pensar que a requisição vinha de uma nova origem.

![Injeção de IP no XFF](./images/ip-injection.png)

O ataque foi então automatizado usando o recurso *Pitchfork* do Burp Intruder. Dois *payloads* foram iterados simultaneamente: 
1. Uma lista de possíveis nomes de utilizador.
2. O último octeto do IP injetado no `X-Forwarded-For`, incrementado a cada requisição para garantir um "novo IP" a cada tentativa.

Uma análise baseada no tempo de resposta (*timing attack* passivo) permitiu identificar o utilizador válido, e um segundo ataque focado na senha resultou no acesso bem-sucedido.

### PoC Lab 2: Acesso Administrativo Indevido via X-Original-URL
Neste cenário, o painel de administração (`/admin`) estava bloqueado pelo proxy de front-end, retornando um erro `403 Forbidden` sem sequer tocar a aplicação principal.

![Acesso bloqueado na rota /admin](./images/access-denied-admin.png)

A validação foi contornada alterando o path principal da requisição para a raiz `GET /` (que é permitida pelo front-end) e injetando o cabeçalho `X-Original-URL: /admin`. O middleware do back-end leu o cabeçalho, sobrescreveu o path e entregou o painel administrativo restrito.

![Bypass de roteamento via X-Original-URL](./images/bypass-url-rewriting.png)

Para executar a ação crítica de excluir um usuário (`/admin/delete?username=carlos`), observou-se uma discrepância no tratamento de métodos HTTP. Inicialmente a aplicação falhou ao não encontrar parâmetros na rota forjada via GET. Modificando a requisição para o método `POST`, colocando o alvo no cabeçalho e passando os parâmetros no corpo, o bypass foi concretizado.

![Mudança de método e exclusão executada](./images/user-deletion.png)

> **Nota do Investigador:** Embora o bypass da exclusão tenha funcionado através da conversão para o método `POST`, o padrão arquitetural em muitos frameworks lida com este cabeçalho reescrevendo estritamente o path. Portanto, uma forma alternativa (e muitas vezes primária) de explorar essa falha seria manter o método `GET` e injetar os parâmetros de rota na requisição principal (`GET /?username=carlos`), usando `X-Original-URL: /admin/delete` apenas para sobrescrever o componente de caminho (roteamento).

## 4. Impacto e Mitigação (Remediation)

A confiança não validada em cabeçalhos de roteamento e identificação permite que invasores mascarados naveguem livremente por APIs ocultas e realizem ataques de força bruta ilimitados.

**Estratégias de Mitigação (Blue Team):**

* **Configuração Segura de XFF:** O balanceador de carga ou proxy de borda deve descartar (drop) quaisquer cabeçalhos `X-Forwarded-For` vindos diretamente da internet. O proxy deve reescrever o cabeçalho com o IP TCP real da conexão do cliente antes de repassar para a rede interna. O back-end só deve confiar neste cabeçalho se a requisição vier de um IP de nó interno conhecido.
* **Defesa em Profundidade na Autenticação:** A limitação baseada em IP é insuficiente como única linha de defesa. A aplicação deve implementar CAPTCHAs lógicos após múltiplas falhas de login da mesma conta (e não apenas do mesmo IP) para mitigar a automação de requisições.
* **Sanitização de Roteamento (X-Original-URL):** Caso o back-end não necessite de suporte legado a reescrita de URLs, a capacidade de ler cabeçalhos como `X-Original-URL` ou `X-Rewrite-URL` deve ser completamente desativada na camada da aplicação ou framework. Se necessário por razões arquiteturais, o proxy de front-end deve atuar como uma *whitelist*, limpando esses cabeçalhos de todas as requisições externas não autorizadas.