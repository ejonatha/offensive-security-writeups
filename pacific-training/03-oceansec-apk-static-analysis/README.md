# Módulo 3 - Pentest em Aplicações Android: OceanSec
 
Atividade do processo seletivo da Pacific, valendo 100 pontos, sendo 24 de teoria e 76 de análise prática em cima do `oceansec.apk`. A regra principal: dava pra resolver tudo sem instalar o app, sem celular, sem emulador e sem root, só análise estática do pacote. As flags seguem o formato `PacSec{...}`.
 
## Metodologia
 
O enunciado pede pra situar o teste dentro do framework da OWASP Mobile Application Security (MAS): o MASVS define os requisitos de segurança que o app deve cumprir, o MASWE cataloga as fraquezas mapeadas pra cada categoria do MASVS, e o MASTG reúne os testes e técnicas pra verificar esses requisitos na prática. É o MASTG que eu consultei pra saber *como* testar cada controle.
 
A abordagem que segui: levantar a estrutura do pacote e ler o manifesto pra entender componentes, permissões e configurações; depois descompilar código e recursos atrás de segredos, endpoints e falhas de lógica; só por último mexer no que sobrou: as bibliotecas nativas, que são o ponto mais custoso de analisar.
 
Ferramentas: dex2jar e JD-GUI pra descompilar o bytecode Java/Kotlin, Ghidra pra engenharia reversa das libs nativas (`.so`), apktool pra desempacotar o APK e reconstruir os recursos decodificados numa estrutura navegável, e VS Code com scripts Python/Java pra reproduzir as lógicas de desofuscação fora do app.
 
## Mapeando o pacote
 
Antes de entrar em qualquer lógica de negócio, vale saber onde cada coisa mora dentro de um APK:
 
| O que você procura | Onde fica |
|---|---|
| Biblioteca nativa compilada (`.so`) | `lib/` |
| Permissões declaradas | `AndroidManifest.xml` |
| Componentes acessíveis a outros apps | `AndroidManifest.xml` |
| Bytecode compilado das classes | `classes.dex` |
| Arquivo de configuração empacotado sem compilação, sem resource ID, aberto por caminho em tempo de execução | `assets/` |
| Texto de interface e valor de referência tipo `@string/app_name` | `res/` e `resources.arsc` |
 
O `AndroidManifest.xml` de um APK compactado não abre como XML legível num editor de texto, ele é armazenado em formato XML binário e precisa de uma ferramenta que entenda esse formato (o apktool, no meu caso) antes de virar texto. `classes.dex` é o primeiro arquivo de bytecode do pacote.
 
## Flag 1 - montando o vault certo (`VaultAssembler`)
 
Na classe `com.oceansec.app.vault.VaultAssembler` existem dois métodos: `assemble()` e `legacyAssemble()`. O objetivo era descobrir qual dos dois realmente produz a flag válida.
 
`legacyAssemble()` é uma armadilha: ele usa os fragmentos errados: concatena o retorno dos métodos `decoyFragment()` das classes `VaultPartN`, em vez de `fragment()`, e, além de usar a fonte errada, já bastando isso pra ser insuficiente, ainda concatena em ordem errada e com quantidade insuficiente de partes (só `VaultPart3`, `VaultPart1` e `VaultPart5`, nessa ordem).
 
`assemble()` é o método correto: usa todas as 6 classes `VaultPart1` a `VaultPart6`, na ordem certa, puxando dados do método `fragment()` de cada uma.
 
Cada `VaultPartN.fragment()` aplica duas transformações ao literal da classe, em sequência: primeiro um decode de Base64, depois uma inversão de string. Um exemplo dessa cadeia:
 
```
literal original:        e2NIU2NhUA==
resultado intermediário: {ceScaP
fragmento final:         PacSec{
```
 
(o Base64 decodifica pra string invertida, e invertendo de novo cai no fragmento real)
 
**Flag:** `PacSec{l091c_15_0ur_fr13nd}`
 
## As camadas de codificação (`WeakVault`)
 
`WeakVault.unlock()` usa três métodos de `DeviceProfile`, cada um puxando dado de um artefato diferente do APK:
 
| Método | Artefato de origem |
|---|---|
| `DeviceProfile.meta()` | `AndroidManifest.xml` |
| `DeviceProfile.ui()` | `res/` e `resources.arsc` |
| `DeviceProfile.asset()` | `assets/` |
 
Especificamente: `meta()` lê o campo `android:value` da metadata `com.oceansec.telemetry.profile` no manifesto e devolve o texto cifrado (em Base64) que vai ser decriptado por XOR. `ui()` lê a string `sync_state_message` em `res/values/strings.xml`, que vale `"NMZXS==="`, um valor em Base32 que, decodificado, vira a chave do XOR. `asset()` lê o campo `charset` em `assets/telemetry_profile.json`, que é o alfabeto de decodificação do Base32. Extraí os três valores com o apktool, que desempacota o APK em diretórios navegáveis com os recursos já decodificados.
 
O XOR em si usa dois operandos: `arrayOfByte2` (o texto cifrado, decodificado de Base64 a partir de `meta()`) e `arrayOfByte3` (a chave, construída por `decodeBlock()`, que recebe `"NMZXS==="` e o alfabeto do JSON, remove o padding com `.replace("=", "")` e decodifica cada caractere Base32 em 5 bits até formar bytes completos). A chave resultante é `6B 33 79` em hexadecimal, `k3y` em ASCII.
 
O detalhe interessante: a chave tem só 3 bytes, mas o dado cifrado é bem maior. O código reaproveita a chave ciclicamente via módulo (`arrayOfByte3[b % arrayOfByte3.length]`) o padrão clássico de **repeating-key XOR**.
 
A partir daí, dava pra seguir a cadeia de decodificação camada por camada. O retorno bruto de `WeakVault.unlock()` (a "camada 0") é:
 
```
VIVkR2FsVXIWbXBsTTJONIRrZDBaazB5TIdwTIIxSTU=
```
 
Dali, são necessárias 3 decodificações Base64 em sequência pra chegar na flag:
 
```
Camada 1: VUdGaIUyVmplM2N6Tkd0Zk0yNWpNGR9
Camada 2: UGFjU2Vje3czNGtfM25jMGR9
Flag:     PacSec{w34k_3nc0d}
```
 
**Flag:** `PacSec{w34k_3nc0d}`
 
## Superfície de ataque: manifesto, componentes e integridade
 
Com os segredos mapeados, a segunda parte da análise foi em cima de configuração e exposição de componentes.
 
**Tráfego cleartext por versão de Android.** O manifesto não declara `android:usesCleartextTraffic` nem referencia um `network_security_config`. Com `targetSdkVersion` 34, o comportamento muda conforme a versão do Android instalada: no Android 8.0 (API 26), tráfego HTTP sem TLS é permitido por padrão, já que o bloqueio só passou a valer a partir da API 28; no Android 9 (API 28), esse mesmo tráfego já vem bloqueado por padrão. A permissão `INTERNET` autoriza acesso à rede em geral, mas não tem nada a ver com cleartext, são camadas distintas. Na prática, o app nem chega a fazer transmissão HTTP sem TLS: a única URL presente no código é `https://internal.oceansec.local/api`, já em HTTPS. E vale reforçar: `targetSdkVersion` define o comportamento *esperado* pelo app, mas quem de fato aplica a política de bloqueio é o sistema operacional instalado no aparelho, um Android 8.0 não implementa esse bloqueio, independente do que o `targetSdkVersion` diga.
 
**StrandHogg via `taskAffinity`.** A `MainActivity` usa `launchMode="singleTask"` e mantém `taskAffinity` padrão, a combinação clássica de risco pra esse ataque. Uma aplicação maliciosa pode declarar a mesma afinidade de task pra corresponder ao pacote legítimo e, usando `singleTask` também, se inserir na pilha de tasks do app real, exibindo sua própria UI quando o usuário volta pro app. A mitigação é definir uma `taskAffinity` única e explícita (`android:taskAffinity="com.oceansec.app.main"`). Isso sozinho não prova que o ataque funciona pois precisa também de um dispositivo rodando Android 9 ou anterior e de um app malicioso já instalado com a configuração correspondente. As correções contra StrandHogg entraram a partir do Android 10 (API 29); como o `minSdkVersion` do APK é 24, a faixa entre API 24 e 28 (Android 7.0 a 9) é a vulnerável.
 
**`debuggable` e o `IntegrityChecker` furado.** O manifesto declara `android:debuggable`. Com acesso ADB autorizado, isso permite anexar um debugger ao processo em tempo de execução e ler variáveis, memória e fluxo, no caso deste APK, isso inclui extrair a chave XOR (`k3y`) e o texto cifrado diretamente da memória, antes ou durante a decriptação. O app até tem uma classe `IntegrityChecker` com três verificações: `isDebugged()` (via `Debug.isDebuggerConnected()`), `isEmulator()` (via `Build.FINGERPRINT`, `Build.MODEL`, `Build.HARDWARE`) e `isRooted()` (procurando binários `su` e `Superuser.apk`). Só que, no resto do app, apenas `isEmulator()` é de fato chamada, em `MainActivity.onCreate()`, encerrando a execução se detectar emulador. `isDebugged()` e `isRooted()` nunca são chamadas, tornando-as inúteis na prática. E mesmo a checagem ativa não resiste a alguém que consegue instrumentar o processo: com `debuggable="true"` e ADB, dá pra anexar um debugger e forçar `isEmulator()` a retornar `false` em tempo de execução, contornando a checagem sem alterar nada no APK.
 
**Outra configuração de risco.** O `<application>` também declara `android:allowBackup="true"`, que permite extrair os dados do app via ADB sem precisar de root, expondo arquivos internos, bancos de dados e preferências em produção. É um risco diferente do anterior: a chave XOR na memória é dado *em uso*; o `allowBackup` expõe dado *em repouso* no dispositivo, acessível a qualquer um com acesso físico e ADB habilitado.
 
**Componentes exportados.** Considerando a `MainActivity` como launcher e os demais pela função observada no código:
 
| Componente | Exportação necessária? |
|---|---|
| `MainActivity` | Necessária (é o launcher) |
| `DebugActivity` | Não necessária |
| `SyncActivity` | Necessária (depende do requisito de produto) |
| `FlagReceiver` | Necessária, mas com proteção |
 
A `SyncActivity` está exportada com um filtro `BROWSABLE` pra HTTPS no domínio `apk.oceansec.com`, `pathPrefix="/v1"`. Seu `onCreate()` chama `c.g()`, que monta a URL e dispara um GET com dois cabeçalhos: `Authorization` (um Bearer token gerado por `t()`) e `Cookie` (valor de `AuthBridge.getCookieValue()`). Não dá pra afirmar que a requisição sempre se completa só lendo o código: há um `catch` vazio que absorve qualquer exceção silenciosamente. Um token hardcoded (`DEBUG_AUTHORIZATION`, valor `"Bearer oceansec-demo-token"`) aparece na classe, mas é só um resquício de desenvolvimento, `c.g()` nunca o referencia.
 
A `DebugActivity` está exportada e responde ao esquema `oceansec://vault`. Seu `onCreate()` só chama `super.onCreate()`, sem lógica nenhuma, abre uma tela vazia. Existe um método `getLegacyToken()` na classe, mas ele não prova que outro app consiga capturar esse valor: é público, mas retorna uma string hardcoded internamente, sem expor isso via Intent de resposta ou qualquer mecanismo de IPC. O risco real da `DebugActivity` é a exposição sem autenticação, não o vazamento do token em si.
 
Mitigação proposta pra cada componente: `MainActivity` mantém `exported="true"` por ser launcher; `DebugActivity` vira `exported="false"` (não tem função legítima que exija abertura externa, e mesmo removendo o intent-filter, ainda precisa do `exported="false"` explícito, já que um intent-filter sozinho não força exportação a partir da API 31+); `SyncActivity` depende do produto, se o deep link HTTPS for intencional, continua `exported="true"`, senão vira `false` com o filtro removido; e o `FlagReceiver` deve ganhar uma permissão customizada via `android:permission`, mantendo `exported="true"` só pra quem tiver essa permissão, sem isso, qualquer app pode disparar o broadcast `com.oceansec.app.SYNC_RESULTS`.
 
## Flag 2 - reproduzindo a requisição do servidor
 
Com o JD-GUI aberto, a reconstrução da URL acontece na classe `com.oceansec.app.o.c`, método `g()`, que chama o método `h()` e as variáveis `F0`, `F1` e `F2`. Tanto `h()` quanto essas variáveis têm algo em comum: todos chamam um método `B`, passando um array de inteiros, dados ofuscados por XOR com o operando fixo `0x2A` (42 em decimal). Como XOR é simétrico, aplicar o mesmo operando de novo reverte a ofuscação. Recriei essa lógica numa classe à parte e, rodando, já obtive a URL completa:
 
```
https://apk.oceansec.com/v1/fleet/sync
```
 
(`h()` → `apk.oceansec.com`, `f0` → `/v1`, `f1` → `/fleet`, `f2` → `/sync`)
 
Só a URL não é suficiente pra fechar a requisição. Voltando pro método `g()`, depois de montar a URL, um token de autorização é anexado, guardado na variável `STR2`, que chama o método `T` (ou `t()`). É aí que está a lógica de construção do token: ele concatena um segredo estático (`s4lt_0c34n_2024`), ofuscado da mesma forma que a URL, mas com um operando de XOR diferente (`0x11`), com `":"` e a hora atual no fuso de Brasília (GMT-03:00), formatada com zero à esquerda se menor que 10. Essa string inteira passa por SHA-256, e os 24 primeiros caracteres hexadecimais do hash formam o token. Como a hora é o único componente variável, o token muda a cada hora.
 
Reproduzi essa lógica localmente (classe própria no VS Code) e consegui gerar o token válido pro horário.
 
Faltava ainda o segundo cabeçalho: `Cookie`. No JD-GUI, o valor vem da classe `AuthBridge`, carregado por uma biblioteca nativa chamada `auth` (`System.loadLibrary("auth")`) através da função `getCookieValue()`. Abrindo essa lib no Ghidra e localizando a função no Symbol Tree, o decompilador mostra que o retorno não é nada ofuscado, é literalmente a string `"auth.cookie"`.
 
Com a URL, o token (regenerado pro horário atual) e o valor fixo do cookie, dava pra reproduzir a requisição real:
 
```bash
curl https://apk.oceansec.com/v1/fleet/sync \
  -H "Authorization: Bearer <token gerado por t() para a hora atual>" \
  -H "Cookie: auth=auth.cookie"
```
 
A resposta do servidor devolveu a flag.
 
**Flag:** `PacSec{7h3_t0k3n_0f_7h3_h0ur}`
 
## Flag 3 - engenharia reversa da lib nativa
 
Essa flag pedia pra analisar `lib/x86_64/liboceansec.so` sem executar o aplicativo. Carregando a lib no Ghidra e localizando a função `oceansec_derive` (chamada pela JNI associada a `NativeBridge.getSecret()`) no Symbol Tree, o decompilador mostra que ela recebe um ponteiro de saída e itera 25 vezes sobre uma `vault_table` fixa, de 25 bytes, localizada no endereço `0x00102040`. Em cada posição, aplica duas operações XOR sequenciais: primeiro com um contador que começa em 3 e incrementa de 7 em 7 a cada iteração, depois com a constante `0x42`. No final, escreve um byte nulo terminador.
 
Copiei a `vault_table` byte a byte do Ghidra e reescrevi o algoritmo em Python:
 
```python
vault_table = [
    0x11, 0x29, 0x30, 0x09, 0x38, 0x07, 0x14, 0x47,
    0x4e, 0x27, 0x3e, 0x4d, 0x21, 0x43, 0x45, 0x1f,
    0x06, 0x67, 0xab, 0xfe, 0xbf, 0xb0, 0xec, 0x94, 0x94
]
result = []
bVar2 = 3
for i in range(0x19):
    bVar3 = vault_table[i] ^ bVar2
    bVar2 = (bVar2 + 7) & 0xFF
    result.append(bVar3 ^ 0x42)
print(''.join(chr(b) for b in result))
```
 
Rodando o script, a saída já é a flag.
 
**Flag:** `PacSec{17'5_4_b17_h4rd3r}`
 
## Flag 4 - abrindo o cofre AES
 
A última etapa envolvia a classe `SecureStorage`. No JD-GUI, o método `reveal()` mostra que a string `VAULT_DATA` é decriptada com AES, modo ECB, padding PKCS5:
 
```
VAULT_DATA = "Ik8S/m2TU4opDlIXp7+0Aw48aPKpMdmDKET7jG8TKOE="
```
 
A chave mestra (`MASTER_KEY`) vem do método `a()` da classe `D`. Essa classe chama `UniqueVault.unlock()`, cujo retorno passa por um MD5 convertido manualmente pra hexadecimal minúsculo (nibble a nibble, usando a tabela `"0123456789abcdef"`). O detalhe que vale registrar: o retorno de `unlock()` é uma string Base64 aninhada, decodificando 3 vezes em sequência, dá pra chegar numa flag, mas o método `a()` **não** usa essa flag como entrada do MD5. Ele usa a "camada 0", isto é, o Base64 bruto do retorno de `unlock()`, antes de qualquer decodificação.
 
Recriei a classe `D` e o método `a()` localmente, com esse Base64 da camada 0 hardcoded diretamente (pulando a chamada real a `UniqueVault.unlock()`), e rodando obtive a chave mestra: o MD5 resultante, já em hexadecimal, é
 
```
3a6d773614562dbba7b2d8154ccab8a7
```
 
Essa string de 32 caracteres é usada diretamente como chave AES via `SecretKeySpec`. Recriei a classe `SecureStorage` copiando a lógica do JD-GUI, só trocando a origem da chave pelo valor que acabei de obter, e rodando o script a saída foi a flag final.
 
**Flag:** `PacSec{7h3_l457_0n3}`
 
## Vídeo com a reprodução completa
 
Gravei a resolução das flags 17, 18 e 19, exigência da própria atividade, pra validar as respostas abertas do formulário. O vídeo mostra as classes no JD-GUI, os scripts de desofuscação e as requisições reproduzidas: [link do vídeo](https://www.youtube.com/watch?v=4Vcm7a79y8w).
 
## Resumo das flags
 
| # | Etapa | Flag |
|---|---|---|
| 1 | Montagem do vault (`VaultAssembler`) | `PacSec{l091c_15_0ur_fr13nd}` |
| 2 | Camadas de codificação (`WeakVault`) | `PacSec{w34k_3nc0d}` |
| 3 | Requisição ao servidor (URL + token + cookie) | `PacSec{7h3_t0k3n_0f_7h3_h0ur}` |
| 4 | Engenharia reversa da lib nativa (`liboceansec.so`) | `PacSec{17'5_4_b17_h4rd3r}` |
| 5 | Cofre AES (`SecureStorage`) | `PacSec{7h3_l457_0n3}` |
 