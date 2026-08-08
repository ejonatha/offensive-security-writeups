# Information Disclosure

**Fonte:** [PortSwigger Web Security Academy](https://portswigger.net/web-security/information-disclosure)  
**Módulo:** Information Disclosure  
**Labs concluídos:** 5/5

## Conceito

Information disclosure (ou information leakage) ocorre quando uma aplicação expõe dados sensíveis de forma não intencional, seja para usuários comuns, atacantes, ou qualquer cliente HTTP. Os dados vazados podem ser:

- Dados de outros usuários
- Dados comerciais sensíveis
- Dados técnicos da aplicação

O impacto varia de baixo a crítico, mas a classe importa sempre: qualquer informação sobre o ambiente facilita ataques subsequentes.

## Vetores cobertos

### Lab 1 - Error Messages

Mensagens de erro verbosas expõem detalhes internos da aplicação diretamente na resposta HTTP. O vetor mais comum é forçar um erro manipulando parâmetros de entrada.

**Exemplo:** Enviar um tipo inválido em um parâmetro numérico (`productId=string`) pode retornar uma stack trace contendo versão do framework, linguagem, caminho absoluto do arquivo e até queries SQL.

<img src="./images/error-message.png">

Isso acontece porque ambientes de desenvolvimento habilitam verbose errors para facilitar debug. O problema é quando esse comportamento persiste em produção, por ausência de configuração diferenciada por ambiente ou por falta de um error handler genérico.

### Lab 2 - Debug Page em Produção

Frameworks costumam expor páginas de diagnóstico com variáveis de ambiente, configurações internas, segredos e estado da aplicação. Essas páginas existem para facilitar troubleshooting em dev, mas não devem estar acessíveis em produção, pois assim como essas informações são úteis durante o desenvolvimento, elas também são extremamente úteis para um invasor se vazarem no ambiente de produção.

**Exemplo:** Endpoint `/cgi-bin/phpinfo.php` acessível publicamente. A página expõe variáveis de ambiente, incluindo a `SECRET_KEY` da aplicação.

**Por que acontece:** A rota existe no código ou na configuração do servidor, e nenhuma regra de controle de acesso foi aplicada sobre ela.

**Obs:** O caminho `/cgi-bin/phpinfo.php` no lab foi exposto por um comentário in-line no HTML.

### Lab 3 - Backup Files

Editores de texto e ferramentas de desenvolvimento costumam criar arquivos temporários ou de backup automaticamente (`arquivo.php~`, `arquivo.bak`, `arquivo.swp`). Se esses arquivos chegam ao webroot e o servidor está configurado para servir arquivos estáticos sem restrição, o código-fonte fica exposto.

**Exemplo:** `GET /backup/ProductTemplate.java.bak` retorna o código-fonte da classe, incluindo a connection string do banco de dados com credenciais hardcoded.

**Por que acontece:** Arquivos gerados por IDE/editor não são rastreados pelo `.gitignore` ou pelos processos de build, e acabam deployados junto com a aplicação. O servidor web, sem restrições de tipo de arquivo, serve qualquer coisa que esteja no diretório.

### Lab 4 - Insecure Configuration (TRACE + Proxy Header)

**Objetivo do lab:** deletar o usuário `carlos` via painel admin.

#### Hipótese

O método TRACE irá ecoar nossa requisição e revelar como ela chega ao back-end, um erro de configuração que dará as informações necessárias para acessar o painel admin.
#### PoC

**Passo 1 — Identificar o header via TRACE**

Enviei `TRACE /login HTTP/2` pelo Burp Repeater. O método `TRACE` ecoa na resposta o request exato recebido pelo servidor, incluindo headers adicionados por proxies intermediários. A resposta revelou o header `X-Custom-Ip-Authorization: 177.37.150.140` (meu IP externo), injetado automaticamente pelo proxy do front-end.

<img src="./images/proxy-header.png">

**Passo 2 — Tentar acessar /admin**

`GET /admin` retornou: _"Admin interface only available to local users"_. A restrição é por IP, verificada via o header `X-Custom-Ip-Authorization`.

<img src="./images/admin.png">

**Passo 3 — Bypass com loopback**

Sem conhecer a faixa de IP interna, testei o endereço de loopback. O proxy não sobrescreve valores já presentes no header, apenas injeta quando ausente. Enviei:

<img src="./images/loopback-addr.png">

Resposta: HTML do painel admin, incluindo os endpoints de gerenciamento de usuários.

**Passo 4 — Deletar carlos**

O HTML expôs o endpoint `/admin/delete?username=carlos`. Executei:

```
GET /admin/delete?username=carlos HTTP/2
Host: <lab>.web-security-academy.net
X-Custom-Ip-Authorization: 127.0.0.1
```

Resposta: `302 Found` com redirect para `/admin`. Lab resolvido.
#### Por que funcionou

Dois problemas independentes se encadearam:

- `TRACE` habilitado em produção vazou o nome de um header de controle de acesso que deveria ser opaco
- O mecanismo de autenticação confiou cegamente em um header HTTP controlável pelo cliente, sem validar se a origem era legítima

---

### 5. Version Control History — Lab 5

**Objetivo do lab:** obter a senha do admin e deletar `carlos`.
#### Hipótese

Se o diretório `.git` estiver acessível via web, é possível baixar o repositório completo e inspecionar o histórico de commits em busca de segredos que foram commitados e depois removidos.
#### PoC

**Passo 1 — Verificar exposição do .git**

```
GET /.git/
```

O servidor retornou um directory listing com a estrutura interna do repositório Git.

**Passo 2 — Baixar o repositório**

```bash
wget -r https://<lab>.web-security-academy.net/.git/
```

O `wget` com `-r` faz download recursivo de todos os arquivos do diretório, reconstruindo a estrutura do repositório localmente.

**Passo 3 — Inspecionar o histórico com tig**

```bash
cd <lab>.web-security-academy.net
tig
```

O histórico mostrou dois commits:

<img src="./images/commits.png">

A senha foi exposta no diff: o desenvolvedor removeu a credencial hardcoded e passou a usar variável de ambiente, mas o histórico do Git registra a versão anterior permanentemente.

**Passo 4 — Usar a credencial**

Login com `administrator:dqsliennzon2svv5nfaz` -> acesso ao painel admin -> `carlos` deletado.

<img src="./images/sucesso.png">

#### Por que funcionou

Dois erros independentes:

- O diretório `.git` foi deployado junto com a aplicação e o servidor o serve sem restrição
- Uma credencial foi commitada diretamente no repositório e mesmo após removida do código, persiste no histórico

## Blue Team — Mitigações por vetor

| Vetor                | Mitigação                                                                                                                                 |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Error messages       | Handler genérico em produção; logging interno; nunca expor stack traces ao cliente                                                        |
| Debug pages          | Remover ou bloquear rotas de diagnóstico por ambiente; WAF rule para `/phpinfo`, `/debug`, `/console`                                     |
| Backup files         | `.gitignore` para padrões de editor (`*.bak`, `*~`, `*.swp`); revisar webroot antes de deploy                                             |
| TRACE + proxy header | Desabilitar `TRACE` e `TRACK` no servidor; nunca usar headers HTTP como mecanismo de autenticação sem validação de origem                 |
| .git exposto         | Bloquear acesso a `/.git/` no servidor (`Deny from all` / `return 404`); sem credenciais em código; usar `git-secrets` ou similar |


