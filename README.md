# SOC Case Reports

Relatórios de investigação de alertas que faço durante meus estudos de SOC / Blue Team, em laboratórios de prática (LetsDefend). Cada caso segue o mesmo fluxo de um analista N1: triagem, investigação, IOCs, classificação e recomendações.

> **Aviso:** os casos vêm de ambientes de treinamento, e todos os IPs, domínios e e-mails são fictícios de laboratório. Os relatórios são a minha análise, escrita com as minhas palavras. Não reproduzem enunciados nem conteúdo da plataforma.

## Como cada relatório é organizado

1. Resumo do alerta
2. Linha do tempo
3. Investigação (evidências e fontes consultadas)
4. IOCs
5. Mapeamento MITRE ATT&CK
6. Veredito (True Positive / False Positive) e justificativa
7. Contenção e recomendações

O modelo está em [`templates/case-report.md`](templates/case-report.md).

## Casos

### Phishing
| Caso | Resumo | Relatório |
|---|---|---|
| SOC146 | Phishing com anexo Excel 4.0 macros | [link](cases/phishing/) |
| SOC141 | Phishing com URL maliciosa | [link](cases/phishing/) |
| Invoice | Phishing "Invoice" | [link](cases/phishing/) |
| COVID19 Vaccine | Phishing "COVID19 Vaccine" | [link](cases/phishing/) |
| Meeting | Phishing "Meeting" | [link](cases/phishing/) |

### Ataques web
| Caso | Resumo | Relatório |
|---|---|---|
| SQL Injection | SQLi contra WebServer1001 | [link](cases/web-attacks/) |
| XSS refletido | XSS em `/search/?q=` | [link](cases/web-attacks/) |
| Web shell | RCE via `POST /video/` | [link](cases/web-attacks/) |
| DVWA | Análise de log Apache do DVWA | [link](cases/web-attacks/) |
| IDOR | `POST /get_user_info/` com `user_id` sequencial | [link](cases/web-attacks/) |
| LFI (SOC170) | Path traversal em WebServer1006 | [link](cases/web-attacks/) |

*(Troque cada `[link]` pelo caminho do arquivo quando o relatório estiver pronto.)*

## Ferramentas usadas

SIEM · Wireshark · VirusTotal · Linux · análise de logs Apache · MITRE ATT&CK

## Autora

**Geovanna Gaspar Ribeiro** — [LinkedIn](https://www.linkedin.com/in/gegwspar)
