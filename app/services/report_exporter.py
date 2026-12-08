import csv
import io
import json
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def export_json_bytes(report: dict) -> bytes:
    return json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")


def export_csv_bytes(report: dict) -> bytes:
    output = io.StringIO()
    writer = csv.writer(output, delimiter=";")
    writer.writerow(["Secao", "Indicador", "Valor", "Observacao"])

    writer.writerow(["Geral", "Alvo Analisado", report.get("target", ""), ""])
    writer.writerow(["Geral", "Data/Hora (UTC)", report.get("timestamp", ""), ""])
    writer.writerow(["Geral", "Status Geral", report.get("overall_status", ""), ""])
    writer.writerow(["Geral", "IP Principal", report.get("primary_ip", "N/D"), ""])

    rdap = report.get("rdap", {})
    writer.writerow(["RDAP", "Domínio Registrável", rdap.get("registrable_domain", ""), ""])
    writer.writerow(["RDAP", "Registrador", rdap.get("registrar", ""), ""])
    writer.writerow(["RDAP", "Criação", rdap.get("created_at", ""), ""])
    writer.writerow(["RDAP", "Vencimento", rdap.get("expires_at", ""), ""])
    writer.writerow(["RDAP", "Status", ", ".join(rdap.get("status", [])), ""])
    writer.writerow(["RDAP", "Nameservers", ", ".join(rdap.get("nameservers", [])), ""])

    dns_recs = report.get("dns", {}).get("records", {})
    for rtype, vals in dns_recs.items():
        writer.writerow(["DNS", f"Registro {rtype}", " | ".join(vals) if vals else "Ausente", ""])

    avail = report.get("availability", {})
    for proto in ("http", "https"):
        p_data = avail.get(proto, {})
        writer.writerow(
            [
                "Disponibilidade",
                proto.upper(),
                str(p_data.get("status_code") or "Indisponível"),
                f"Tempo: {p_data.get('response_time_ms', 'N/D')} ms | URL Final: {p_data.get('final_url', '')}",
            ]
        )

    ssl_data = report.get("ssl", {})
    writer.writerow(["SSL/TLS", "Válido", "Sim" if ssl_data.get("valid") else "Não", ssl_data.get("error") or ""])
    writer.writerow(["SSL/TLS", "Emissor", ssl_data.get("issuer", ""), ""])
    writer.writerow(["SSL/TLS", "Vencimento", ssl_data.get("not_after", ""), f"Dias restantes: {ssl_data.get('days_remaining', 'N/D')}"])
    writer.writerow(["SSL/TLS", "Protocolo / Cifra", f"{ssl_data.get('tls_protocol', 'N/D')} / {ssl_data.get('cipher_suite', 'N/D')}", ""])

    host_data = report.get("hosting", {})
    writer.writerow(["Hospedagem", "ASN", host_data.get("asn", ""), host_data.get("organization", "")])
    writer.writerow(["Hospedagem", "Faixa IP", host_data.get("ip_range", ""), f"País: {host_data.get('country', '')}"])

    ports = report.get("ports", {}).get("open_ports", [])
    for p in ports:
        writer.writerow(["Portas TCP", f"Porta {p['port']}", p["state"], p["service"]])

    ps = report.get("posture_score", {})
    if ps:
        writer.writerow(["Postura", "Score Consolidado", f"{ps.get('total_score', 0)}/100 (Conceito {ps.get('grade', '-')})", ps.get("classification", "")])

    email_s = report.get("email_security", {})
    if email_s.get("applicable"):
        spf = email_s.get("spf", {})
        dmarc = email_s.get("dmarc", {})
        writer.writerow(["E-mail Auth", "SPF Lookups (RFC 7208)", f"{spf.get('dns_lookups', 0)}/10", spf.get("all_policy", "")])
        writer.writerow(["E-mail Auth", "DMARC Política", f"p={dmarc.get('policy', 'ausente')}", f"pct={dmarc.get('percentage', 'N/D')} | rua={dmarc.get('rua_reporting', '')}"])

    ct = report.get("ct_logs", {})
    if ct.get("applicable"):
        writer.writerow(["CT Logs", "Subdomínios Públicos (crt.sh)", str(ct.get("unique_subdomains_count", 0)), ", ".join(ct.get("unique_subdomains", [])[:15])])

    sec = report.get("security", {})
    for h in sec.get("security_headers", []):
        writer.writerow(["Segurança", h["header"], h["status"].upper(), h["value"]])
    for f in sec.get("findings", []):
        writer.writerow(["Alertas", f["titulo"], f["severidade"].upper(), f["evidencia"]])

    return ("\ufeff" + output.getvalue()).encode("utf-8")


def export_pdf_bytes(report: dict) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"Diagnóstico Web 3.0 - {report.get('target', '')}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitleDW",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=15,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )
    sub_style = ParagraphStyle(
        "SubDW",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        textColor=colors.HexColor("#475569"),
        spaceAfter=12,
    )
    h2_style = ParagraphStyle(
        "H2DW",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11,
        textColor=colors.HexColor("#1E3A8A"),
        spaceBefore=10,
        spaceAfter=6,
    )
    cell_style = ParagraphStyle(
        "CellDW",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#1E293B"),
    )

    def p(text: str) -> Paragraph:
        safe = str(text or "N/D").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return Paragraph(safe, cell_style)

    def make_table(rows: list[list], col_widths: list[float]) -> Table:
        tbl = Table(rows, colWidths=col_widths, repeatRows=1)
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                    ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
                    ("TOPPADDING", (0, 0), (-1, 0), 6),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 1), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 1), (-1, -1), 4),
                ]
            )
        )
        return tbl

    story = []
    story.append(Paragraph("DIAGNÓSTICO WEB 3.0 — RELATÓRIO TÉCNICO DE INFRAESTRUTURA", title_style))
    story.append(
        Paragraph(
            f"Alvo: <b>{report.get('target', 'N/D')}</b> | Data/Hora (UTC): {report.get('timestamp', 'N/D')} | "
            f"Resultado Geral: <b>{report.get('overall_status', 'N/D')}</b>",
            sub_style,
        )
    )

    story.append(Paragraph("1. Identificação do Domínio e Informações RDAP", h2_style))
    rdap = report.get("rdap", {})
    story.append(
        make_table(
            [
                ["Campo", "Informação"],
                [p("Domínio Registrável"), p(rdap.get("registrable_domain", "N/D"))],
                [p("IP Principal Resolvido"), p(report.get("primary_ip") or "Não resolvido")],
                [p("Registrador"), p(rdap.get("registrar", "Não informado"))],
                [p("Data de Criação"), p(rdap.get("created_at", "Não disponível"))],
                [p("Data de Vencimento"), p(rdap.get("expires_at", "Não disponível"))],
                [p("Status RDAP"), p(", ".join(rdap.get("status", [])) or "N/D")],
                [p("Nameservers"), p(", ".join(rdap.get("nameservers", [])) or "N/D")],
            ],
            [52 * mm, 126 * mm],
        )
    )

    story.append(Paragraph("2. Disponibilidade Web (HTTP / HTTPS)", h2_style))
    avail = report.get("availability", {})
    http_d = avail.get("http", {})
    https_d = avail.get("https", {})
    story.append(
        make_table(
            [
                ["Protocolo", "Status HTTP", "Tempo (ms)", "URL Final / Diagnóstico"],
                [
                    p("HTTP (80)"),
                    p(str(http_d.get("status_code") or "Falha")),
                    p(str(http_d.get("response_time_ms") or "N/D")),
                    p(http_d.get("error") or http_d.get("final_url", "")),
                ],
                [
                    p("HTTPS (443)"),
                    p(str(https_d.get("status_code") or "Falha")),
                    p(str(https_d.get("response_time_ms") or "N/D")),
                    p(https_d.get("error") or https_d.get("final_url", "")),
                ],
            ],
            [28 * mm, 28 * mm, 26 * mm, 96 * mm],
        )
    )

    story.append(Paragraph("3. Certificado SSL/TLS", h2_style))
    ssl_d = report.get("ssl", {})
    story.append(
        make_table(
            [
                ["Parâmetro", "Valor"],
                [p("Validade"), p("Válido" if ssl_d.get("valid") else f"Inválido / Ausente ({ssl_d.get('error') or 'verificar alertas'})")],
                [p("Emissor"), p(ssl_d.get("issuer", "N/D"))],
                [p("Sujeito / Domínios (SAN)"), p(", ".join(ssl_d.get("san_domains", [])[:8]) or ssl_d.get("subject", "N/D"))],
                [p("Vigência"), p(f"Início: {ssl_d.get('not_before', 'N/D')} | Fim: {ssl_d.get('not_after', 'N/D')}")],
                [p("Dias Restantes"), p(str(ssl_d.get("days_remaining") if ssl_d.get("days_remaining") is not None else "N/D"))],
                [p("Protocolo e Cifra"), p(f"{ssl_d.get('tls_protocol', 'N/D')} | {ssl_d.get('cipher_suite', 'N/D')}")],
            ],
            [52 * mm, 126 * mm],
        )
    )

    story.append(Paragraph("4. Identificação de Hospedagem e Infraestrutura", h2_style))
    host_d = report.get("hosting", {})
    story.append(
        make_table(
            [
                ["Atributo", "Detalhe"],
                [p("ASN / Organização"), p(f"{host_d.get('asn', 'N/D')} — {host_d.get('organization', 'N/D')}")],
                [p("Faixa de IP / País"), p(f"{host_d.get('ip_range', 'N/D')} | País: {host_d.get('country', 'N/D')}")],
                [p("Indícios CDN"), p("; ".join(host_d.get("cdn_indicators", [])) or "Nenhum indício claro detectado")],
                [p("Indícios Proxy Reverso"), p("; ".join(host_d.get("reverse_proxy_indicators", [])) or "Nenhum indício claro detectado")],
            ],
            [52 * mm, 126 * mm],
        )
    )

    story.append(Paragraph("5. Análise de Registros DNS", h2_style))
    dns_rows = [["Tipo", "Registros Encontrados"]]
    for rtype, vals in report.get("dns", {}).get("records", {}).items():
        dns_rows.append([p(rtype), p(" | ".join(vals) if vals else "Nenhum registro encontrado")])
    story.append(make_table(dns_rows, [28 * mm, 150 * mm]))

    story.append(Paragraph("6. Varredura de Portas TCP", h2_style))
    ports_d = report.get("ports", {})
    open_p = ports_d.get("open_ports", [])
    if open_p:
        p_rows = [["Porta", "Protocolo", "Estado", "Serviço Associado"]]
        for item in open_p:
            p_rows.append([p(str(item["port"])), p("TCP"), p(item["state"]), p(item["service"])])
        story.append(make_table(p_rows, [25 * mm, 25 * mm, 35 * mm, 93 * mm]))
    else:
        story.append(Paragraph("Nenhuma porta TCP aberta identificada no escopo verificado (ou varredura não executada).", cell_style))

    story.append(Paragraph("7. Verificações de Segurança, Alertas e Recomendações", h2_style))
    sec_d = report.get("security", {})
    sec_rows = [["Cabeçalho de Segurança", "Status", "Valor Observado"]]
    for h in sec_d.get("security_headers", []):
        sec_rows.append([p(h["header"]), p(h["status"].upper()), p(h["value"])])
    story.append(make_table(sec_rows, [55 * mm, 28 * mm, 95 * mm]))

    findings = sec_d.get("findings", []) + report.get("dns", {}).get("diagnostics", [])
    if findings:
        story.append(Spacer(1, 6))
        f_rows = [["Severidade", "Alerta / Diagnóstico", "Evidência / Recomendação"]]
        for f in findings:
            sev = f.get("severidade") or f.get("nivel") or "info"
            title = f.get("titulo") or f.get("registro") or ""
            evid = f.get("evidencia") or f.get("mensagem") or ""
            f_rows.append([p(sev.upper()), p(title), p(evid)])
        story.append(make_table(f_rows, [25 * mm, 55 * mm, 98 * mm]))

    ps = report.get("posture_score", {})
    if ps:
        story.append(Paragraph("8. Score Explicável de Postura de Segurança", h2_style))
        p_rows = [["Pilar Avaliado", "Pontuação", "Deduções / Observações"]]
        for p_item in ps.get("pillars", {}).values():
            ded = "; ".join(p_item.get("deductions", [])) or "Nenhuma penalidade aplicada."
            p_rows.append([p(p_item.get("label", "")), p(f"{p_item.get('score', 0)} / {p_item.get('max', 25)}"), p(ded)])
        p_rows.append([p("TOTAL CONSOLIDADO"), p(f"{ps.get('total_score', 0)} / 100 (Grau {ps.get('grade', '-')})"), p(ps.get("classification", ""))])
        story.append(make_table(p_rows, [52 * mm, 34 * mm, 92 * mm]))

    email_s = report.get("email_security", {})
    if email_s.get("applicable"):
        story.append(Paragraph("9. Auditoria de Autenticação de E-mail (SPF, DMARC, MTA-STS)", h2_style))
        spf = email_s.get("spf", {})
        dmarc = email_s.get("dmarc", {})
        mta = email_s.get("mta_sts", {})
        story.append(
            make_table(
                [
                    ["Mecanismo", "Status / Resultado"],
                    [p("SPF (Lookups RFC 7208)"), p(f"{spf.get('dns_lookups', 0)}/10 lookups | Política: {spf.get('all_policy', 'Ausente')}")],
                    [p("DMARC"), p(f"p={dmarc.get('policy', 'ausente')} | sp={dmarc.get('subdomain_policy', 'ausente')} | pct={dmarc.get('percentage', 'N/D')} | RUA: {dmarc.get('rua_reporting', 'N/D')}")],
                    [p("MTA-STS / TLS-RPT"), p(f"MTA-STS: {'Presente' if mta.get('present') else 'Ausente'} | TLS-RPT: {'Presente' if mta.get('tls_rpt_present') else 'Ausente'}")],
                ],
                [52 * mm, 126 * mm],
            )
        )

    doc.build(story)
    return buffer.getvalue()
