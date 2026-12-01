# PortSwigger Web Security Academy - Labs

Write-ups e anotações técnicas desenvolvidos durante os estudos na [Web Security Academy](https://portswigger.net/web-security) da PortSwigger, acompanhados de PoCs pontuais em APIs públicas para validação de comportamento HTTP.

O foco de cada documento está em registrar a hipótese testada, as requisições relevantes (via Burp Suite), a causa raiz da falha e as mitigações recomendadas sob a ótica de Blue Team.

| Pasta | Arquivo | Conteúdo documentado |
|---|---|---|
| `Falsificacao_de_Solicitacao_(CSRF)` | `bypassing-referer-validation.md` | Bypass de proteção CSRF baseada em `Referer` por remoção do cabeçalho e validação fraca de string (2 labs) |
| `Information_Disclosure` | `information-disclosure.md` | Módulo completo (5/5 labs): error messages, `phpinfo.php`, arquivos `.bak`, `TRACE` + `X-Custom-Ip-Authorization` e exposição de `/.git/` |
| `Injecao_de_Cabecalho_Host` | `password-reset-poisoning.md` | *Password Reset Poisoning* via injeção no cabeçalho `Host` levando a *Account Takeover* (1 lab) |
| `Quebra_de_Controle_de_Acesso_e_Proxy` | `proxy-headers-access-bypass.md` | Bypass de rate limiting com `X-Forwarded-For` e contorno de restrição em `/admin` via `X-Original-URL` (2 labs) |

---

### Padrão dos write-ups

* **Conceito e hipótese:** mecanismo por trás da falha e o que está sendo validado.
* **Exploração (PoC):** requisições HTTP, comportamento observado e passo a passo até a comprovação.
* **Impacto e mitigação:** causa raiz da vulnerabilidade e correções práticas no servidor, proxy ou aplicação.