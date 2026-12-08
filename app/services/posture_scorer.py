def compute_posture_score(
    availability: dict,
    ssl_info: dict,
    dns_info: dict,
    security_info: dict,
    email_sec: dict,
    ports_info: dict,
) -> dict:
    pillars = {
        "disponibilidade": {"label": "Disponibilidade & Rede", "max": 25, "score": 25, "deductions": []},
        "tls": {"label": "Criptografia SSL/TLS", "max": 25, "score": 25, "deductions": []},
        "headers": {"label": "Hardening Web & Cabeçalhos", "max": 25, "score": 25, "deductions": []},
        "dns_email": {"label": "Higiene DNS & Autenticação E-mail", "max": 25, "score": 25, "deductions": []},
    }

    # 1. Disponibilidade (25 pts)
    if not availability.get("dns_resolved"):
        pillars["disponibilidade"]["score"] = 0
        pillars["disponibilidade"]["deductions"].append("-25 pts: Domínio sem resolução DNS.")
    elif not availability.get("server_available"):
        pillars["disponibilidade"]["score"] = 5
        pillars["disponibilidade"]["deductions"].append("-20 pts: Servidor indisponível via HTTP/HTTPS.")
    else:
        https_d = availability.get("https", {})
        http_d = availability.get("http", {})
        if not https_d.get("reachable"):
            pillars["disponibilidade"]["score"] -= 12
            pillars["disponibilidade"]["deductions"].append("-12 pts: Porta HTTPS (443) inacessível.")
        elif https_d.get("status_code") and int(https_d["status_code"]) >= 500:
            pillars["disponibilidade"]["score"] -= 10
            pillars["disponibilidade"]["deductions"].append(f"-10 pts: Erro interno HTTPS ({https_d['status_code']}).")

        if http_d.get("reachable") and not str(http_d.get("final_url", "")).startswith("https://"):
            pillars["disponibilidade"]["score"] -= 4
            pillars["disponibilidade"]["deductions"].append("-4 pts: Tráfego HTTP (80) não redireciona automaticamente para HTTPS.")

        rt = https_d.get("response_time_ms") or http_d.get("response_time_ms")
        if isinstance(rt, (int, float)) and rt > 1500:
            pillars["disponibilidade"]["score"] -= 3
            pillars["disponibilidade"]["deductions"].append(f"-3 pts: Latência elevada na resposta inicial ({rt} ms).")

    # 2. SSL/TLS (25 pts)
    if not ssl_info.get("available"):
        pillars["tls"]["score"] = 0
        pillars["tls"]["deductions"].append("-25 pts: Nenhum certificado SSL/TLS ativo detectado.")
    else:
        if not ssl_info.get("valid"):
            pillars["tls"]["score"] -= 18
            pillars["tls"]["deductions"].append("-18 pts: Certificado SSL/TLS inválido, expirado ou cadeia não confiável.")
        days_rem = ssl_info.get("days_remaining")
        if isinstance(days_rem, int) and 0 <= days_rem <= 15:
            pillars["tls"]["score"] -= 5
            pillars["tls"]["deductions"].append(f"-5 pts: Certificado próximo do vencimento ({days_rem} dias).")
        proto = ssl_info.get("tls_protocol") or ""
        if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
            pillars["tls"]["score"] -= 10
            pillars["tls"]["deductions"].append(f"-10 pts: Protocolo TLS obsoleto negociado ({proto}).")

    # 3. Hardening Web & Cabeçalhos (25 pts)
    header_weights = {
        "strict-transport-security": 6,
        "content-security-policy": 6,
        "x-frame-options": 4,
        "x-content-type-options": 4,
        "referrer-policy": 3,
    }
    for h in security_info.get("security_headers", []):
        key = h.get("key", "")
        if h.get("status") != "presente" and key in header_weights:
            w = header_weights[key]
            pillars["headers"]["score"] -= w
            pillars["headers"]["deductions"].append(f"-{w} pts: Cabeçalho {h.get('header')} ausente ou inadequado.")

    risky_ports = {21, 23, 445, 3389, 5900, 6379, 27017}
    open_ports = {p.get("port") for p in ports_info.get("open_ports", [])}
    exposed_risky = sorted(open_ports & risky_ports)
    if exposed_risky:
        penalty = min(8, len(exposed_risky) * 4)
        pillars["headers"]["score"] -= penalty
        pillars["headers"]["deductions"].append(
            f"-{penalty} pts: Portas administrativas/sensíveis expostas publicamente ({', '.join(map(str, exposed_risky))})."
        )

    # 4. Higiene DNS & E-mail (25 pts)
    dnsbl_listed = [b["lista"] for b in security_info.get("dnsbl", []) if b.get("status") == "listado"]
    if dnsbl_listed:
        pillars["dns_email"]["score"] -= 12
        pillars["dns_email"]["deductions"].append(f"-12 pts: IP listado em DNSBL ({', '.join(dnsbl_listed)}).")

    if email_sec.get("applicable"):
        spf = email_sec.get("spf", {})
        dmarc = email_sec.get("dmarc", {})
        if not spf.get("present"):
            pillars["dns_email"]["score"] -= 5
            pillars["dns_email"]["deductions"].append("-5 pts: Registro SPF ausente.")
        elif not spf.get("within_rfc_limit", True):
            pillars["dns_email"]["score"] -= 4
            pillars["dns_email"]["deductions"].append("-4 pts: SPF excede o limite de 10 DNS lookups (RFC 7208).")
        elif spf.get("all_status") == "critico":
            pillars["dns_email"]["score"] -= 6
            pillars["dns_email"]["deductions"].append("-6 pts: SPF configurado com '+all' (permissivo).")

        if not dmarc.get("present"):
            pillars["dns_email"]["score"] -= 5
            pillars["dns_email"]["deductions"].append("-5 pts: Política DMARC ausente.")
        elif dmarc.get("policy") == "none":
            pillars["dns_email"]["score"] -= 2
            pillars["dns_email"]["deductions"].append("-2 pts: DMARC em modo apenas monitoramento (p=none).")

    for p in pillars.values():
        p["score"] = max(0, p["score"])

    total_score = sum(p["score"] for p in pillars.values())
    if total_score >= 85:
        grade = "A"
        classification = "Excelente Postura"
    elif total_score >= 70:
        grade = "B"
        classification = "Boa Postura (Melhorias Pontuais)"
    elif total_score >= 50:
        grade = "C"
        classification = "Atenção Moderada"
    else:
        grade = "D"
        classification = "Crítico — Ação Recomendada"

    all_deductions = []
    for p in pillars.values():
        all_deductions.extend(p["deductions"])

    return {
        "total_score": total_score,
        "max_score": 100,
        "grade": grade,
        "classification": classification,
        "pillars": pillars,
        "deductions": all_deductions,
    }
