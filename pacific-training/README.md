# Pacific Sec - Programa de Formação (Write-ups)

Write-ups adaptados a partir dos relatórios técnicos entregues durante o Programa de Formação da Pacific Sec (julho a novembro de 2026). Todos os documentos foram reescritos em versão pública, removendo qualquer informação confidencial ou restrita ao ambiente do treinamento.

O repositório reúne **apenas os módulos que contaram com atividades práticas customizadas pela Pacific**. Módulos puramente teóricos ou baseados em laboratórios externos não estão documentados aqui: no módulo de Web, por exemplo, a prática envolveu diversos laboratórios da PortSwigger, mas o foco deste portfólio é a aplicação final customizada do módulo (`Atrium`).

| Pasta | Módulo da ementa | Conteúdo |
|---|---|---|
| `01-recon-threat-modeling-oceansec` | Módulo 2 (Coleta de Informações) + Módulo 3 (Modelagem de Ameaças) | OSINT e threat modeling sobre a OceanSec, empresa fictícia do treinamento |
| `02-web-pentest-atrium` | Módulo 5 (Pentest em Aplicações Web) | CTF da plataforma Atrium: SQL Injection, XSS e SSRF documentados em detalhe, mais o mapa das 23 flags |
| `03-mobile-android` | Módulo 6 (Pentest em Aplicações Android) | Análise estática de aplicativos Android |
| `04-exploitation-pivoting-netdiag` (em breve publico) | Módulo 8 (Exploração) | NetDiag: Shellshock, Meterpreter e pivoting |
| `05-post-exploitation-linux` (em breve publico) | Módulo 9-10 (Pós-Exploração) | Elevação local de privilégio em Linux |
| `06-post-exploitation-windows` (em breve publico) | Módulo 9-10 (Pós-Exploração) | Elevação local de privilégio em Windows |
| `07-active-directory` (em breve publico) | Módulo 9-10 (Pós-Exploração) | Active Directory: enumeração, escalada, movimentação lateral e persistência |

Os módulos 1 (Introdução e Metodologia), 4 (Análise de Vulnerabilidades com Nuclei, Nessus e ZAP) e 7 (Engenharia Social) não têm pasta própria por terem sido majoritariamente teóricos ou não terem gerado um relatório de atividade prática customizada no mesmo formato dos demais.

---

### Por onde começar

Para uma leitura rápida, `02-web-pentest-atrium` é o material mais denso tecnicamente, com cadeia de exploração completa (`SQLi -> credenciais -> SSRF`). Já `01-recon-threat-modeling-oceansec` mostra um trabalho bem diferente, focado em correlação manual de OSINT e modelagem de ameaças, sem exploração ativa.