import re
import dns.resolver
import dns.exception


def _query_txt(resolver: dns.resolver.Resolver, qname: str) -> list[str]:
    try:
        answers = resolver.resolve(qname, "TXT")
        return ["".join(part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part) for part in rdata.strings) for rdata in answers]
    except Exception:
        return []


def _count_spf_lookups(resolver: dns.resolver.Resolver, domain: str, visited: set[str] | None = None, depth: int = 0) -> tuple[int, list[str], str]:
    if visited is None:
        visited = set()
    domain_l = domain.lower().rstrip(".")
    if domain_l in visited or depth > 10:
        return 0, [f"Loop ou profundidade excessiva detectada em {domain_l}"], ""
    visited.add(domain_l)

    txts = _query_txt(resolver, domain_l)
    spfs = [t for t in txts if t.lower().startswith("v=spf1")]
    if not spfs:
        return 0, [], ""

    raw_spf = spfs[0]
    tokens = raw_spf.split()
    lookups = 0
    notes: list[str] = []

    for tok in tokens[1:]:
        clean = tok.lstrip("+-~?")
        lower_tok = clean.lower()

        if lower_tok.startswith("include:"):
            target_dom = clean.split(":", 1)[1]
            lookups += 1
            sub_lookups, sub_notes, _ = _count_spf_lookups(resolver, target_dom, visited, depth + 1)
            lookups += sub_lookups
            notes.extend(sub_notes)
        elif lower_tok.startswith("redirect="):
            target_dom = clean.split("=", 1)[1]
            lookups += 1
            sub_lookups, sub_notes, _ = _count_spf_lookups(resolver, target_dom, visited, depth + 1)
            lookups += sub_lookups
            notes.extend(sub_notes)
        elif lower_tok == "a" or lower_tok.startswith("a:") or lower_tok.startswith("a/"):
            lookups += 1
        elif lower_tok == "mx" or lower_tok.startswith("mx:") or lower_tok.startswith("mx/"):
            lookups += 1
        elif lower_tok == "ptr" or lower_tok.startswith("ptr:"):
            lookups += 1
            notes.append("Mecanismo 'ptr' desencorajado pela RFC 7208 (lento e não confiável).")
        elif lower_tok.startswith("exists:"):
            lookups += 1

    return lookups, notes, raw_spf


def analyze_email_security(host: str, is_ip: bool = False, dns_records: dict | None = None) -> dict:
    if is_ip:
        return {
            "applicable": False,
            "summary": "Auditoria de autenticação de e-mail aplicável apenas a nomes de domínio.",
            "spf": {},
            "dmarc": {},
            "mta_sts": {},
            "bimi": {},
            "recommendations": [],
        }

    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 3.5
    resolver.lifetime = 5.5

    dns_records = dns_records or {}
    mx_list = dns_records.get("MX", [])
    dkim_list = dns_records.get("DKIM", [])

    # SPF Deep Inspection
    spf_lookups, spf_notes, spf_raw = _count_spf_lookups(resolver, host)
    spf_all_policy = "Não definida"
    spf_all_status = "alerta"
    if spf_raw:
        if "-all" in spf_raw:
            spf_all_policy = "-all (HardFail — Rejeição rigorosa)"
            spf_all_status = "seguro"
        elif "~all" in spf_raw:
            spf_all_policy = "~all (SoftFail — Aceita com marcação)"
            spf_all_status = "moderado"
        elif "?all" in spf_raw:
            spf_all_policy = "?all (Neutro — Baixa proteção)"
            spf_all_status = "alerta"
        elif "+all" in spf_raw:
            spf_all_policy = "+all (PERIGOSO — Autoriza qualquer servidor)"
            spf_all_status = "critico"

    if spf_lookups > 10:
        spf_notes.append(f"Excesso de consultas DNS no SPF ({spf_lookups}/10 permitidas pela RFC 7208) — gera falha PermError.")

    # DMARC Tag Parser
    dmarc_list = dns_records.get("DMARC") or [d for d in _query_txt(resolver, f"_dmarc.{host}") if "v=dmarc1" in d.lower()]
    dmarc_raw = dmarc_list[0] if dmarc_list else ""
    dmarc_tags = {}
    if dmarc_raw:
        for part in dmarc_raw.split(";"):
            part = part.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                dmarc_tags[k.strip().lower()] = v.strip()

    policy = dmarc_tags.get("p", "ausente").lower()
    sub_policy = dmarc_tags.get("sp", policy if policy != "ausente" else "ausente").lower()
    pct = dmarc_tags.get("pct", "100" if dmarc_raw else "N/D")
    adkim = dmarc_tags.get("adkim", "r (Relaxed)" if dmarc_raw else "N/D")
    aspf = dmarc_tags.get("aspf", "r (Relaxed)" if dmarc_raw else "N/D")
    rua = dmarc_tags.get("rua", "Não configurado")

    # MTA-STS & TLS-RPT & BIMI
    mta_sts_txt = [t for t in _query_txt(resolver, f"_mta-sts.{host}") if "v=stsv1" in t.lower()]
    tls_rpt_txt = [t for t in _query_txt(resolver, f"_smtp._tls.{host}") if "v=tlsrptv1" in t.lower()]
    bimi_txt = [t for t in _query_txt(resolver, f"default._bimi.{host}") if "v=bimi1" in t.lower()]

    recommendations: list[dict] = []
    if not spf_raw:
        recommendations.append({"severidade": "alerta", "titulo": "Configurar registro SPF", "detalhe": "Publique um registro TXT 'v=spf1 ... -all' listando apenas servidores autorizados a enviar e-mails."})
    elif spf_all_status in ("alerta", "critico"):
        recommendations.append({"severidade": "erro" if spf_all_status == "critico" else "alerta", "titulo": "Endurecer mecanismo 'all' no SPF", "detalhe": f"Política atual ({spf_all_policy}) permite spoofing. Prefira '~all' durante testes e '-all' em produção."})
    if spf_lookups > 10:
        recommendations.append({"severidade": "erro", "titulo": "Reduzir DNS Lookups do SPF (RFC 7208)", "detalhe": f"Foram contabilizados {spf_lookups} lookups recursivos (limite máximo: 10). Consolide 'includes' ou utilize SPF flattening."})

    if not dmarc_raw:
        recommendations.append({"severidade": "alerta", "titulo": "Implementar DMARC (_dmarc)", "detalhe": "Crie '_dmarc." + host + "' iniciando com 'v=DMARC1; p=none; rua=mailto:dmarc@" + host + "' e evolua para 'p=quarantine' ou 'p=reject'."})
    elif policy == "none":
        recommendations.append({"severidade": "info", "titulo": "DMARC em modo apenas monitoramento (p=none)", "detalhe": "A política 'p=none' não bloqueia e-mails falsificados. Após validar relatórios RUA, migre para 'p=quarantine' ou 'p=reject'."})

    if not mta_sts_txt:
        recommendations.append({"severidade": "info", "titulo": "MTA-STS ausente", "detalhe": "Implementar MTA-STS (_mta-sts) garante criptografia TLS obrigatória no transporte SMTP entre servidores."})

    return {
        "applicable": True,
        "has_mx": len(mx_list) > 0,
        "dkim_selectors_found": len(dkim_list),
        "spf": {
            "present": bool(spf_raw),
            "record": spf_raw or "Ausente",
            "dns_lookups": spf_lookups,
            "dns_lookups_limit": 10,
            "within_rfc_limit": spf_lookups <= 10,
            "all_policy": spf_all_policy,
            "all_status": spf_all_status,
            "notes": spf_notes,
        },
        "dmarc": {
            "present": bool(dmarc_raw),
            "record": dmarc_raw or "Ausente",
            "policy": policy,
            "subdomain_policy": sub_policy,
            "percentage": pct,
            "dkim_alignment": adkim,
            "spf_alignment": aspf,
            "rua_reporting": rua,
        },
        "mta_sts": {
            "present": bool(mta_sts_txt),
            "record": mta_sts_txt[0] if mta_sts_txt else "Ausente",
            "tls_rpt_present": bool(tls_rpt_txt),
            "tls_rpt_record": tls_rpt_txt[0] if tls_rpt_txt else "Ausente",
        },
        "bimi": {
            "present": bool(bimi_txt),
            "record": bimi_txt[0] if bimi_txt else "Ausente",
        },
        "recommendations": recommendations,
    }
