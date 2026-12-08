# Diagnóstico Web 3.0 — Plataforma de Infraestrutura, Redes & SecOps

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Async%20REST%20%2B%20SSE-009688?logo=fastapi&logoColor=white)
![Security](https://img.shields.io/badge/Security-Anti--SSRF%20%7C%20Non--Invasive-emerald)
![License](https://img.shields.io/badge/License-MIT-slate)

Plataforma local em **Python e FastAPI** desenvolvida para diagnóstico técnico não invasivo de domínios, servidores e infraestrutura web. Combina análise de **DNS**, **autenticação de e-mail (SPF/DMARC/MTA-STS)**, **transparência de certificados (CT Logs)**, **inspeção SSL/TLS**, **RDAP**, **ASN/CDN**, **auditoria de cabeçalhos HTTP**, **monitoramento contínuo** e **score explicável de postura de segurança**.

---

## Diferenciais Técnicos e de Engenharia

1. **Score Explicável de Postura (0–100 pontos):** Avaliação transparente dividida em 4 pilares (*Disponibilidade & Rede*, *Criptografia SSL/TLS*, *Hardening Web & Cabeçalhos* e *Higiene DNS & E-mail*), detalhando exatamente cada dedução aplicada.
2. **Auditoria Profunda de E-mail (RFC 7208 & DMARC):** Contagem recursiva de *DNS lookups* no SPF (alertando sobre risco de `PermError` acima de 10 lookups), análise de políticas DMARC (`p=none`, `quarantine`, `reject`), alinhamento `adkim`/`aspf`, `MTA-STS`, `TLS-RPT` e `BIMI`.
3. **Inteligência Passiva via Certificate Transparency (`crt.sh`):** Descoberta passiva de subdomínios e histórico recente de emissão de certificados públicos sem varredura ativa invasiva.
4. **Modo CLI + Exportação Sanitizada:** Execução via linha de comando (`python -m app.cli`) para automação/CI e geração de relatórios **PDF Sanitizados** que mascaram IPs, blocos CIDR e números de série para compartilhamento seguro em auditorias ou portfólio.
5. **Segurança por Padrão (Anti-SSRF & Governança):**
   - Servidor vinculado exclusivamente à interface loopback (`127.0.0.1`).
   - Bloqueio rigoroso contra SSRF em endereços privados (`RFC 1918`), loopback, link-local (`169.254.0.0/16`) e reservados.
   - Exigência explícita de confirmação de autorização do proprietário antes de qualquer varredura de portas TCP.
6. **Codificação UTF-8 Garantida de Ponta a Ponta:** Respostas HTTP, exportações CSV (com BOM UTF-8), PDF (ReportLab) e interface web sem falhas de acentuação.

---

## Arquitetura do Sistema

```text
+-------------------------------------------------------------------+
|                   Interface Web (HTML/CSS/JS) & CLI               |
+---------------------------------+---------------------------------+
                                  | REST API + Server-Sent Events (SSE)
+---------------------------------v---------------------------------+
|                    FastAPI Server (127.0.0.1)                     |
|         Validação de Entrada • Anti-SSRF • Rate Limiting          |
+---------------------------------+---------------------------------+
                                  |
+---------------------------------v---------------------------------+
|                     Orquestrador Assíncrono                       |
|  +-------------+  +---------------+  +-------------------------+  |
|  | DNS & PTR   |  | Email Auth    |  | RDAP & CT Logs (crt.sh) |  |
|  +-------------+  +---------------+  +-------------------------+  |
|  +-------------+  +---------------+  +-------------------------+  |
|  | HTTP/HTTPS  |  | SSL/TLS X.509 |  | ASN / CDN / Reputação   |  |
|  +-------------+  +---------------+  +-------------------------+  |
+---------------------------------+---------------------------------+
                                  |
          +-----------------------+-----------------------+
          v                                               v
+-------------------+                           +-------------------+
|  SQLite Storage   |                           | Exportador &      |
| Histórico/Alertas |                           | Sanitizador PDF   |
+-------------------+                           +-------------------+
```

---

## Como Executar

### 1. Interface Web no Windows 10 / 11
1. Extraia o projeto em uma pasta local (ex.: `C:\Projetos\diagnostico-web-3`).
2. Dê duplo clique em **`iniciar_windows.bat`** (cria `.venv`, instala dependências com binários pré-compilados e abre `http://127.0.0.1:8765`).

### 2. Uso via Linha de Comando (CLI)
```bash
# Resumo rápido no terminal
python -m app.cli exemplo.com.br

# Exportar relatório PDF sanitizado (mascarando IPs para compartilhamento)
python -m app.cli exemplo.com.br --format pdf --sanitize -o relatorio_seguro.pdf

# Saída estruturada em JSON
python -m app.cli exemplo.com.br --format json -o diagnostico.json
```

### 3. Executar Testes Automatizados
```bash
python tests/test_suite.py
```

---

## Aviso Legal e Uso Ético
Esta ferramenta foi projetada exclusivamente para **diagnóstico defensivo, auditoria de ativos próprios e fins educacionais**. Utilize a funcionalidade de varredura de portas apenas em sistemas sobre os quais você possua autorização expressa.
