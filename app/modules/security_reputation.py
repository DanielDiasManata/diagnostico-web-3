import dns.resolver
import httpx

SECURITY_HEADERS_SPEC = [
    {
        "header": "strict-transport-security",
        "label": "HSTS (Strict-Transport-Security)",
        "description": "Força conexões HTTPS e previne ataques de downgrade SSL.",
    },
    {
        "header": "content-security-policy",
        "label": "CSP (Content-Security-Policy)",
        "description": "Mitiga XSS e injeção de scripts restringindo origens confiáveis.",
    },
    {
        "header": "x-frame-options",
        "label": "X-Frame-Options",
        "description": "Protege contra ataques de Clickjacking em iframes.",
    },
    {
        "header": "x-content-type-options",
        "label": "X-Content-Type-Options",
        "description": "Impede MIME-sniffing no navegador (valor esperado: nosniff).",
    },
    {
        "header": "referrer-policy",
        "label": "Referrer-Policy",
        "description": "Controla quais informações de origem são enviadas em links externos.",
    },
]

PUBLIC_DNSBLS = [
    ("zen.spamhaus.org", "Spamhaus ZEN"),
    ("bl.spamcop.net", "SpamCop"),
    ("b.barracudacentral.org", "Barracuda Reputation"),
]


async def analyze_security_and_reputation(
    host: str,
    primary_ip: str | None,
    http_headers: dict | None,
    https_headers: dict | None,
    ssl_info: dict | None,
    dns_info: dict | None,
    settings: dict[str, str],
) -> dict:
    active_headers = https_headers if https_headers else (http_headers or {})
    headers_lower = {k.lower(): str(v) for k, v in active_headers.items()}

    headers_audit = []
    for spec in SECURITY_HEADERS_SPEC:
        h_key = spec["header"]
        present = h_key in headers_lower
        val = headers_lower.get(h_key, "Ausente")
        status = "presente" if present else "ausente"
        if h_key == "x-content-type-options" and present and "nosniff" not in val.lower():
            status = "inadequado"
        headers_audit.append(
            {
                "header": spec["label"],
                "key": h_key,
                "status": status,
                "value": val,
                "description": spec["description"],
            }
        )

    technologies = _detect_public_technologies(headers_lower)

    findings = []
    if not https_headers:
        findings.append(
            {
                "severidade": "alerta",
                "titulo": "HTTPS indisponível ou sem resposta",
                "evidencia": "Não foi possível obter resposta válida via HTTPS na porta 443.",
            }
        )
    if ssl_info and ssl_info.get("available") and not ssl_info.get("valid"):
        findings.append(
            {
                "severidade": "erro",
                "titulo": "Certificado SSL/TLS inválido ou não confiável",
                "evidencia": "; ".join(ssl_info.get("validation_issues", [])) or "Falha na validação da cadeia.",
            }
        )
    if "x-powered-by" in headers_lower:
        findings.append(
            {
                "severidade": "info",
                "titulo": "Exposição de versão/tecnologia no cabeçalho X-Powered-By",
                "evidencia": f"X-Powered-By: {headers_lower['x-powered-by']}",
            }
        )
    if "server" in headers_lower and any(ch.isdigit() for ch in headers_lower["server"]):
        findings.append(
            {
                "severidade": "info",
                "titulo": "Banner detalhado no cabeçalho Server",
                "evidencia": f"Server: {headers_lower['server']}",
            }
        )
    for h in headers_audit:
        if h["status"] == "ausente":
            findings.append(
                {
                    "severidade": "alerta",
                    "titulo": f"Cabeçalho de segurança ausente: {h['header']}",
                    "evidencia": h["description"],
                }
            )

    dnsbl_results = _check_dnsbls(primary_ip)
    external_reputation = await _check_optional_reputation_apis(host, primary_ip, settings)

    return {
        "security_headers": headers_audit,
        "technologies": technologies,
        "findings": findings,
        "dnsbl": dnsbl_results,
        "external_reputation": external_reputation,
    }


def _detect_public_technologies(headers_lower: dict[str, str]) -> list[dict]:
    techs = []
    server = headers_lower.get("server")
    if server:
        techs.append({"categoria": "Servidor Web / Borda", "tecnologia": server, "evidencia": f"Server: {server}"})

    powered = headers_lower.get("x-powered-by")
    if powered:
        techs.append({"categoria": "Runtime / Framework", "tecnologia": powered, "evidencia": f"X-Powered-By: {powered}"})

    generator = headers_lower.get("x-generator")
    if generator:
        techs.append({"categoria": "CMS / Gerador", "tecnologia": generator, "evidencia": f"X-Generator: {generator}"})

    if "cf-ray" in headers_lower:
        techs.append({"categoria": "CDN / WAF", "tecnologia": "Cloudflare", "evidencia": f"CF-RAY: {headers_lower['cf-ray']}"})
    if "x-vercel-id" in headers_lower:
        techs.append({"categoria": "Plataforma Cloud", "tecnologia": "Vercel", "evidencia": "Cabeçalho X-Vercel-ID"})
    if "x-amz-cf-id" in headers_lower:
        techs.append({"categoria": "CDN", "tecnologia": "Amazon CloudFront", "evidencia": "Cabeçalho X-Amz-Cf-Id"})
    if "x-drupal-cache" in headers_lower:
        techs.append({"categoria": "CMS", "tecnologia": "Drupal", "evidencia": "Cabeçalho X-Drupal-Cache"})
    if "x-pingback" in headers_lower and "xmlrpc.php" in headers_lower["x-pingback"]:
        techs.append({"categoria": "CMS", "tecnologia": "WordPress", "evidencia": "Cabeçalho X-Pingback"})

    return techs


def _check_dnsbls(primary_ip: str | None) -> list[dict]:
    if not primary_ip or ":" in primary_ip:
        return [
            {
                "lista": "DNSBL IPv4",
                "status": "não aplicável",
                "detalhe": "Verificação DNSBL padrão requer endereço IPv4 público.",
            }
        ]

    reversed_ip = ".".join(reversed(primary_ip.split(".")))
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 2.5
    resolver.lifetime = 3.5

    results = []
    for zone, label in PUBLIC_DNSBLS:
        query = f"{reversed_ip}.{zone}"
        try:
            ans = resolver.resolve(query, "A")
            codes = [r.to_text() for r in ans]
            if any(c.startswith("127.255.255.") for c in codes):
                results.append(
                    {
                        "lista": label,
                        "status": "indeterminado",
                        "detalhe": f"Consulta recusada pelo resolvedor DNS ({', '.join(codes)}).",
                    }
                )
            else:
                results.append(
                    {
                        "lista": label,
                        "status": "listado",
                        "detalhe": f"IP encontrado na lista ({', '.join(codes)}).",
                    }
                )
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            results.append(
                {
                    "lista": label,
                    "status": "limpo",
                    "detalhe": "Não listado.",
                }
            )
        except Exception:
            results.append(
                {
                    "lista": label,
                    "status": "indeterminado",
                    "detalhe": "Tempo limite ou indisponibilidade temporária da lista.",
                }
            )
    return results


async def _check_optional_reputation_apis(host: str, primary_ip: str | None, settings: dict[str, str]) -> list[dict]:
    items = []
    abuse_key = (settings.get("abuseipdb_api_key") or "").strip()
    vt_key = (settings.get("virustotal_api_key") or "").strip()

    if not abuse_key:
        items.append(
            {
                "fonte": "AbuseIPDB",
                "configurado": False,
                "status": "Chave de API não configurada",
                "detalhe": "Opcional. Obtenha uma chave gratuita em https://www.abuseipdb.com/account/api e insira em Configurações.",
            }
        )
    elif primary_ip:
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                r = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": primary_ip, "maxAgeInDays": "90"},
                    headers={"Key": abuse_key, "Accept": "application/json"},
                )
                if r.status_code == 200:
                    d = r.json().get("data", {})
                    score = d.get("abuseConfidenceScore", 0)
                    reports = d.get("totalReports", 0)
                    items.append(
                        {
                            "fonte": "AbuseIPDB",
                            "configurado": True,
                            "status": f"Índice de Abuso: {score}% ({reports} denúncias em 90 dias)",
                            "detalhe": f"ISP: {d.get('isp', 'N/D')} | Tipo de uso: {d.get('usageType', 'N/D')}",
                        }
                    )
                else:
                    items.append(
                        {
                            "fonte": "AbuseIPDB",
                            "configurado": True,
                            "status": f"Erro HTTP {r.status_code}",
                            "detalhe": "Verifique se a chave de API do AbuseIPDB é válida.",
                        }
                    )
        except Exception as exc:
            items.append(
                {
                    "fonte": "AbuseIPDB",
                    "configurado": True,
                    "status": "Falha na consulta",
                    "detalhe": str(exc),
                }
            )

    if not vt_key:
        items.append(
            {
                "fonte": "VirusTotal",
                "configurado": False,
                "status": "Chave de API não configurada",
                "detalhe": "Opcional. Crie uma conta gratuita em https://www.virustotal.com/gui/my-apikey e configure a chave.",
            }
        )
    else:
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                r = await client.get(
                    f"https://www.virustotal.com/api/v3/domains/{host}",
                    headers={"x-apikey": vt_key, "Accept": "application/json"},
                )
                if r.status_code == 200:
                    stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    mal = stats.get("malicious", 0)
                    susp = stats.get("suspicious", 0)
                    harmless = stats.get("harmless", 0)
                    items.append(
                        {
                            "fonte": "VirusTotal",
                            "configurado": True,
                            "status": f"Malicioso: {mal} | Suspeito: {susp} | Limpo: {harmless}",
                            "detalhe": "Análise baseada nos motores públicos do VirusTotal.",
                        }
                    )
                else:
                    items.append(
                        {
                            "fonte": "VirusTotal",
                            "configurado": True,
                            "status": f"Erro HTTP {r.status_code}",
                            "detalhe": "Verifique a chave de API do VirusTotal ou limite de cota.",
                        }
                    )
        except Exception as exc:
            items.append(
                {
                    "fonte": "VirusTotal",
                    "configurado": True,
                    "status": "Falha na consulta",
                    "detalhe": str(exc),
                }
            )

    return items
