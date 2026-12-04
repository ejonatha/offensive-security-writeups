# Módulo 1 - OSINT & Threat Modeling: OceanSec
 
Atividade prática do Processo de Capacitação e Seleção da Pacific (2026). O alvo, OceanSec, é uma empresa fictícia de cibersegurança criada para o treinamento. Escopo: `oceansec.com` e qualquer ativo público associado. Regra principal: nada de scanners automatizados de vulnerabilidade, só reconhecimento manual.
 
A avaliação era inteiramente simulada. A tarefa não era testar senha, fazer pivoting ou tentar qualquer acesso ativo, era coletar o máximo de informação possível e correlacionar os pontos. Tudo que aparece abaixo como "confirmado" foi confirmado cruzando dado público com dado público, nunca interagindo com um sistema além do que já estava exposto.
 
## Resumo
 
| Achado | Como cheguei lá | Status |
|---|---|---|
| Token de API de produção no histórico do Git | Commit antigo do repo público `apt-evasion-toolkit` | Encontrado |
| PAT do GitHub + secret JWT -> PII de 105 funcionários | `.git/config` exposto -> repo privado -> JWT forjado -> API de RH | Explorado de ponta a ponta |
| Buckets S3 públicos com Terraform, logs e credenciais AWS | Três buckets sem *Block Public Access* | Credenciais confirmadas ativas via CloudTrail |
| Fotos de evento expondo M&A confidencial e senha de Wi-Fi | Bucket de mídia corporativa + QR code | Encontrado |
 
Nenhum desses achados exigiu explorar uma vulnerabilidade técnica de verdade. Foi tudo comentário esquecido, diretório sem proteção e segredo que alguém deixou no histórico do commit errado.
 
## Como cheguei lá
 
Comecei do jeito mais chato possível: lendo o site principal. `oceansec.com` sozinho já dava produtos, clientes, nomes de funcionários e e-mails de contato. Com o DevTools aberto em cada página, fui guardando os comentários HTML para olhar depois, eles acabaram sendo a cola de quase toda a investigação.
 
Na página de casos (`oceansec.com/casos.html`) tinha documentos para download. Rodei `exiftool` neles e um PDF trazia como autor "OceanSec Labs Threat Intelligence" sendo a primeira pista de que existe uma subdivisão da empresa com identidade própria. O `robots.txt` listava caminhos sensíveis (que ironicamente servem de mapa para quem olha) e o `security.txt` trazia contato de segurança. Um WHOIS confirmou privacidade de registro via GoDaddy e ausência de DNSSEC.
 
```bash
whois oceansec.com
curl -s https://oceansec.com/robots.txt
exiftool relatorio-casos.pdf
```
 
Um dork simples abriu quatro subdomínios:
 
```
site:oceansec.com
```
 
-> `labs`, `dev`, `intranet`, `investidores`.
 
`intranet.oceansec.com` estava no ar sem autenticação nenhuma, já é uma falha por si só. Lá dentro: posts internos, lista de colaboradores, referências a buckets S3 e um manual de VPN. O manual tinha uma nota de administrador dizendo que o endpoint da API de Pessoas valida JWT com a secret de produção quando acessado fora da rede local, e que um "github de treinamento" tinha um exemplo de como forjar esse token. Foi essa frase que me mandou pro GitHub.
 
```
site:github.com "oceansec"
```
 
A organização tinha três repositórios públicos: `reports` (resumos de relatórios internos antigos, confirmando vulnerabilidades já conhecidas e nunca corrigidas), `apt-evasion-toolkit` e `oceansec-docs` (espelho via GitHub Pages da documentação de engenharia, com IPs internos e stacks completas).
 
No `apt-evasion-toolkit`, um commit (`2c2729b`) removia uma credencial do `config/c2_profile.json`. A mensagem do commit era literalmente "fix: removed hardcoded API credentials", e claro, dava pra ver o diff:
 
```bash
git log -p -- config/c2_profile.json
```
 
```diff
- "oceansec_live_token": "osc_prd_f92b4j29f8_do_not_share"
+ "oceansec_live_token": "INSIRA_SUA_C2_API_KEY_AQUI_ANTES_DE_BUILDAR"
```
 
Esse é o Achado 1. Não testei o token contra nada, afinal, apesar do nome, era um token fictício estando fora do escopo testá-lo. O que dá pra afirmar com segurança: simulando um cenário real, seria um token real de produção (o padrão `osc_prd_` e a própria mensagem do commit confirmam isso) que foi exposto e mal removido, já que ficou intacto no histórico.
 
Segui mapeando: `dev.oceansec.com` tinha Swagger, mapeamento de rede com IPs privados e namespaces Kubernetes, apontando pra um GitLab interno (`internal-git.oceansec.com`). `labs.oceansec.com` tinha artigos técnicos cujos comentários HTML vazaram o ID da conta AWS sandbox e o e-mail da CEO como autora. `investidores.oceansec.com` trazia números financeiros e confirmava a aquisição da CloudShield AI e a abertura de um hub em Miami.
 
Com os buckets que já tinha coletado ao longo do caminho, testei acesso anônimo via AWS CLI:
 
```bash
aws s3 ls s3://assets-oceansec --no-sign-request
aws s3 ls s3://logs-oceansec --no-sign-request
aws s3 ls s3://oceansec-media-corp --no-sign-request
```
 
Três responderam com listagem pública habilitada. Os outros nomes que eu tinha coletado deram `AccessDenied` ou nem existiam.
 
Voltando aos comentários HTML que tinha guardado lá no início, sobraram dois subdomínios que eu ainda não tinha olhado: `api.oceansec.com` e `job-board.oceansec.com`. Foi aí que a investigação ficou séria.
 
## Achado 2 - do comentário esquecido ao banco de RH inteiro
 
Esse foi o achado que mais me ensinou, porque nenhum passo isolado é grave, o problema é a soma.
 
```mermaid
flowchart LR
    A[job-board.oceansec.com<br/>comentário HTML] --> B[api.oceansec.com<br/>/status /info]
    B --> C[.git/config exposto<br/>via fuzzing direcionado]
    C --> D[PAT do GitHub<br/>na URL do remote]
    D --> E[clone do repo privado<br/>core-api-internal]
    E --> F[secret JWT no histórico<br/>da branch oceansec]
    F --> G[client.py forja token válido]
    G --> H[api-hr.pessoas-oceansec.com<br/>/api/colaboradores → 200 OK]
```
 
`api.oceansec.com` tinha endpoints abertos (`/status/`, `/info/`) que devolviam metadados de build, incluindo a origem do repositório (`git@github.com:oceansec-labs/core-api-internal.git`) e uma nota dizendo que o backup do banco é salvo como `backup.sql` na raiz. Um relatório de vulnerabilidade antigo da própria empresa (`Report 2026-022`) já citava falha de bloqueio em diretórios `.git`, então fiz um fuzzing pontual ali:
 
```bash
ffuf -u https://api.oceansec.com/FUZZ -w wordlist-comum.txt
```
 
`.git/config` respondeu. E tinha um Personal Access Token do GitHub direto na URL do remote:
 
```
url = https://x-access-token:github_pat_11BCLAKHY0WRyKS4zqbmbV_...@github.com/OceanSec/core-api-internal.git
```
 
Com esse token, cloná o repositório privado. Duas branches: `main` e `oceansec`. No histórico de commits da `oceansec`, uma secret JWT tinha sido commitada sem querer num commit de "staging temporário" e nunca mais removida de fato, só sobrescrita na versão mais recente, mas o git nunca esquece:
 
```bash
git log -p -- config.json
```
 
Enquanto isso, os comentários HTML de `job-board.oceansec.com` confirmavam que `api-hr.pessoas-oceansec.com` era a API de colaboradores.
 
Com a secret JWT recuperada, usei o próprio script do cliente (`client.py`, que também estava no repo) para forjar um token válido:
 
```bash
python3 client.py --forge-token --secret "<secret extraída>" > results-token-api.txt
curl -H "Authorization: Bearer <token forjado>" https://api-hr.pessoas-oceansec.com/api/colaboradores
```
 
Resposta: `200 OK`, com os 105 registros completos: nome, e-mail, telefone direto e cargo, incluindo a CEO Elena Rostova e o resto da diretoria. O `backup.sql`, de quebra, trazia chaves de API administrativas (com permissão `root`) e hashes de senha. O PAT estava em nome de Roberto Antunes, DPO da empresa (baita ironia).
 
Isso é o único achado que levei até o fim, com prova concreta (HTTP 200 e dump de dados), não só indício.
 
## Achado 3 - Terraform, CloudTrail e uma foto que fechou tudo
 
Os três buckets que respondiam anonimamente (`assets-oceansec`, `logs-oceansec`, `oceansec-media-corp`) guardavam, juntos, código Terraform, logs de CloudTrail/EDR e fotos de eventos corporativos. Separados, cada um desses itens é um vazamento médio. Juntos, viram prova de exploração ativa.
 
O Terraform tinha chave de acesso e secret da AWS em texto puro, além de senha de banco (`FinancePipeline#2026!`) e credencial do AnyDesk (`OceanSec-Q1-Temp!2026`):
 
```hcl
access_key = "AKIAFAKEPROD7ZQX2M9A"
secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEPRODKEY"
```
 
Isso sozinho já seria grave, mas eu não queria assumir que as chaves estavam ativas só porque estavam escritas ali. Fui conferir nos logs de CloudTrail (`aws-cloudtrail-us-east-1-2026-06-18.jsonl`) e encontrei um `GetSecretValue` bem-sucedido usando exatamente essas credenciais, puxando a mesma senha do Terraform. E tinha uma foto de notebook corporativo, com etiqueta de patrimônio visível, mostrando IP interno `10.20.30.45` e ID de AnyDesk `123 456 789`, os dois batendo exatamente com o que estava hardcoded em `miami-office-vpn.tfvars`.
 
Três fontes independentes (código, log de uso e foto física) confirmando o mesmo dado.
 
## Achado 4 - a reunião que não devia ter sido fotografada
 
Dentro de `oceansec-media-corp/eventos/`, tinha fotos de happy hours e da convenção global. Um QR code na raiz da pasta apontava pra uma página de Notion com as senhas de Wi-Fi dos eventos de Miami e Rio, e também a senha da rede do escritório principal (`0c34nS3c0ff1c3@#!`).
 
Uma das fotos, tirada por algum fotógrafo de evento que claramente não pensou nisso, capturou de frente um slide marcado "CONFIDENTIAL — INTERNAL USE ONLY": a CEO Elena Rostova apresentando o "Project Horizon", proposta de fusão com a concorrente NovaShield Global por US$ 1,2 bilhão. Em outra pasta (`cracha-default`) estavam os moldes de crachá em alta resolução, inclusive o da própria CEO.
 
Não usei a senha de Wi-Fi pra entrar na rede nem clonei um crachá (de novo, não era isso que a atividade pedia, afinal era fictício), mas fica registrado como risco documentado, que é o entregável esperado aqui.
 
## Por que o threat model cobre mais do que o meu OSINT
 
O documento de threat modeling não foi montado em cima só do meu relatório de OSINT, foi feito com base no write-up oficial da Pacific, com o laboratório já resolvido por completo. Isso explica por que ele traça caminhos que o meu reconhecimento sozinho não alcançou.
 
| Caminho | Descrição | Bateu com o meu OSINT? |
|---|---|---|
| Obj. 1 / Caminho 1 | job-board -> `.git/config`  PAT → JWT → API de RH | Sim. É o Achado 2, cheguei lá sozinho, com prova em HTTP 200. |
| Obj. 1 / Caminho 2 | academy -> grafana -> reconstrução de JWT -> `integration-client-api` | Não. Eu nunca encontrei `grafana.oceansec.com`, não aparece em nenhum lugar do meu relatório. Foi esse um dos motivos que impediu meu relatório de fechar 100%. |
| Obj. 2 / Caminho 1 | GitHub público -> Terraform -> credenciais AWS -> cluster EKS -> pivoting | Até a parte das credenciais, sim, confirmei que estavam ativas via CloudTrail (Achado 3). O salto até o EKS é o aprofundamento que o gabarito da Pacific mostra, mas que não era parte do que a atividade pedia pra eu testar.|
| Obj. 2 / Caminho 2 | bucket de mídia -> QR code -> Notion -> senha de Wi-Fi -> rede interna | Sim, até a senha. A atividade não pedia conexão de fato. |
 
A diferença apresentada entre a coleta de informações e a modelagem de ameaças é a diferença natural entre o que eu mapeei sozinho e o que o material de referência, já resolvido, cobre. Meu OSINT não fechou 100%, e `grafana.oceansec.com` foi principal ponto que ficou de fora do meu.
 
## Recomendações
 
1. Bloquear *Block Public Access* por padrão em todos os buckets S3, os três que respondiam sozinhos já resolveriam a maior parte da exposição.
2. Tirar qualquer chave, senha ou token de texto claro do código e do Terraform. Cofre de segredos (AWS Secrets Manager ou equivalente) resolve isso de vez.
3. Bloquear `/.git` e diretórios equivalentes no nível do servidor web, não só confiar que ninguém vai adivinhar o caminho.
4. Rotacionar toda credencial e secret JWT encontrada em histórico de commit, reescrever o arquivo não basta, o histórico continua lá.
5. Revisar fotos e vídeos corporativos antes de publicar. Parece óbvio, mas foi o vetor do achado mais caro (o M&A) e de um dos mais fáceis de explorar (a senha de Wi-Fi).
## O que levo disso
 
A parte técnica mais "impressionante" (token no commit, JWT forjado) foi também a mais fácil de encontrar, porque alguém já tinha deixado o caminho desenhado em um comentário HTML ou numa nota de manual. O trabalho real foi anotar tudo e voltar depois. Quase todo achado aqui veio de revisitar algo que eu já tinha visto antes, não de uma descoberta nova.
 