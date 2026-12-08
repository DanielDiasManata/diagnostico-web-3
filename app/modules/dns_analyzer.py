import hashlib
import json
import socket
import dns.resolver
import dns.reversename
import dns.exception


COMMON_DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "mandrill", "mail", "dkim", "s1", "s2"]


def _query_record(resolver: dns.resolver.Resolver, qname: str, rdtype: str) -> list[str]:
    try:
        answers = resolver.resolve(qname, rdtype)
        return [rdata.to_text().strip('"') for rdata in answers]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    except Exception:
        return []


def analyze_dns(host: str, is_ip: bool = False, resolved_ips: list[str] | None = None) -> dict:
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 4.0
    resolver.lifetime = 6.0

    records: dict[str, list[str]] = {
        "A": [],
        "AAAA": [],
        "CNAME": [],
        "MX": [],
        "TXT": [],
        "NS": [],
        "SOA": [],
        "SPF": [],
        "DKIM": [],
        "DMARC": [],
        "PTR": [],
    }
    diagnostics: list[dict] = []

    if is_ip:
        records["A"] = [host] if ":" not in host else []
        records["AAAA"] = [host] if ":" in host else []
        records["PTR"] = _reverse_dns(resolver, host)
        if not records["PTR"]:
            diagnostics.append(
                {
                    "nivel": "alerta",
                    "registro": "PTR",
                    "mensagem": f"Nenhum registro DNS reverso (PTR) encontrado para o IP {host}.",
                }
            )
    else:
        for rtype in ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA"]:
            records[rtype] = _query_record(resolver, host, rtype)

        spf_records = [t for t in records["TXT"] if t.lower().startswith("v=spf1")]
        records["SPF"] = spf_records

        dmarc_raw = _query_record(resolver, f"_dmarc.{host}", "TXT")
        records["DMARC"] = [d for d in dmarc_raw if "v=dmarc1" in d.lower()]

        dkim_found = []
        for sel in COMMON_DKIM_SELECTORS:
            q = f"{sel}._domainkey.{host}"
            ans = _query_record(resolver, q, "TXT")
            for a in ans:
                if "v=dkim1" in a.lower() or "p=" in a.lower():
                    dkim_found.append(f"[{sel}._domainkey] {a}")
        records["DKIM"] = dkim_found

        ips_to_check = records["A"] + records["AAAA"]
        if not ips_to_check and resolved_ips:
            ips_to_check = resolved_ips
        ptr_list = []
        for ip_addr in ips_to_check[:4]:
            ptrs = _reverse_dns(resolver, ip_addr)
            for p in ptrs:
                ptr_list.append(f"{ip_addr} -> {p}")
        records["PTR"] = ptr_list

        if not records["A"] and not records["AAAA"] and not records["CNAME"]:
            diagnostics.append(
                {
                    "nivel": "erro",
                    "registro": "A / AAAA / CNAME",
                    "mensagem": "Nenhum endereço IPv4 (A), IPv6 (AAAA) ou apelido (CNAME) encontrado para o host.",
                }
            )
        if not records["AAAA"]:
            diagnostics.append(
                {
                    "nivel": "info",
                    "registro": "AAAA",
                    "mensagem": "Registro IPv6 (AAAA) ausente. O domínio responde apenas via IPv4.",
                }
            )
        if not records["NS"]:
            diagnostics.append(
                {
                    "nivel": "alerta",
                    "registro": "NS",
                    "mensagem": "Nenhum servidor de nomes autoritativo (NS) retornado diretamente para este subdomínio/domínio.",
                }
            )
        if not records["MX"]:
            diagnostics.append(
                {
                    "nivel": "info",
                    "registro": "MX",
                    "mensagem": "Nenhum registro MX configurado (domínio pode não receber e-mails diretamente).",
                }
            )
        if not records["SPF"]:
            diagnostics.append(
                {
                    "nivel": "alerta",
                    "registro": "SPF",
                    "mensagem": "Registro SPF (v=spf1) ausente. Aumenta o risco de falsificação de remetente (spoofing).",
                }
            )
        elif len(records["SPF"]) > 1:
            diagnostics.append(
                {
                    "nivel": "erro",
                    "registro": "SPF",
                    "mensagem": "Múltiplos registros SPF detectados (inconsistência RFC 7208 — causa falha PermError).",
                }
            )
        if not records["DMARC"]:
            diagnostics.append(
                {
                    "nivel": "alerta",
                    "registro": "DMARC",
                    "mensagem": "Política DMARC (_dmarc) ausente.",
                }
            )
        if not records["DKIM"]:
            diagnostics.append(
                {
                    "nivel": "info",
                    "registro": "DKIM",
                    "mensagem": "Nenhum seletor DKIM padrão identificado (pode utilizar seletor personalizado).",
                }
            )
        if records["CNAME"] and (records["A"] or records["MX"]):
            diagnostics.append(
                {
                    "nivel": "erro",
                    "registro": "CNAME",
                    "mensagem": "Inconsistência RFC 1034: registro CNAME coexistindo com outros registros (A/MX) no mesmo nome.",
                }
            )

    canonical = json.dumps(records, sort_keys=True, ensure_ascii=False)
    records_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    return {
        "host": host,
        "records": records,
        "diagnostics": diagnostics,
        "records_hash": records_hash,
    }


def _reverse_dns(resolver: dns.resolver.Resolver, ip_addr: str) -> list[str]:
    try:
        rev_name = dns.reversename.from_address(ip_addr)
        answers = resolver.resolve(rev_name, "PTR")
        return [r.to_text().rstrip(".") for r in answers]
    except Exception:
        try:
            hostname, _, _ = socket.gethostbyaddr(ip_addr)
            return [hostname]
        except Exception:
            return []
