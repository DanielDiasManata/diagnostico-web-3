import httpx


CDN_SIGNATURES = {
    "Cloudflare": ["cf-ray", "cf-cache-status", "cloudflare"],
    "Amazon CloudFront": ["x-amz-cf-id", "x-amz-cf-pop", "cloudfront"],
    "Akamai": ["x-akamai-transformed", "akamai"],
    "Fastly": ["x-fastly-request-id", "fastly", "x-served-by"],
    "Vercel": ["x-vercel-id", "vercel"],
    "Netlify": ["x-nf-request-id", "netlify"],
    "Sucuri WAF/CDN": ["x-sucuri-id", "sucuri"],
    "Incapsula / Imperva": ["x-iinfo", "incap_ses"],
    "BunnyCDN": ["cdn-pullzone", "bunnycdn"],
    "Azure Front Door / CDN": ["x-azure-ref", "x-fd-int-roxy"],
}


async def analyze_hosting(
    primary_ip: str | None,
    http_headers: dict | None = None,
    ptr_records: list[str] | None = None,
    ns_records: list[str] | None = None,
) -> dict:
    result = {
        "ip": primary_ip,
        "asn": "Não identificado",
        "asn_name": "Não identificado",
        "organization": "Não identificado",
        "ip_range": "Não identificado",
        "country": "Não identificado",
        "network_operator": "Não identificado",
        "cdn_indicators": [],
        "reverse_proxy_indicators": [],
        "estimation_note": (
            "Nota técnica: A detecção de CDN, proxy reverso e provedor baseia-se em registros públicos "
            "RDAP/BGP e cabeçalhos HTTP observáveis. Quando há CDN/proxy ativo, o IP público pertence à borda "
            "da CDN e não necessariamente ao servidor de origem."
        ),
        "error": None,
    }

    if not primary_ip:
        result["error"] = "Nenhum endereço IP público resolvido para consultar ASN e hospedagem."
        return result

    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            resp = await client.get(
                f"https://rdap.org/ip/{primary_ip}",
                headers={"Accept": "application/rdap+json, application/json", "User-Agent": "DiagnosticoWeb/3.0"},
            )
            if resp.status_code == 200:
                data = resp.json()
                start_addr = data.get("startAddress", "")
                end_addr = data.get("endAddress", "")
                if start_addr and end_addr:
                    result["ip_range"] = f"{start_addr} - {end_addr}"
                cidr_list = data.get("cidr0_cidrs", [])
                if cidr_list:
                    c = cidr_list[0]
                    prefix = c.get("v4prefix") or c.get("v6prefix")
                    length = c.get("length")
                    if prefix and length is not None:
                        result["ip_range"] = f"{prefix}/{length} ({result['ip_range']})"

                result["country"] = data.get("country", "Não informado pelo RIR")
                net_name = data.get("name", "")
                if net_name:
                    result["network_operator"] = net_name

                origin_as = data.get("arin_originas0_originautnums") or data.get("originautnums")
                if origin_as and isinstance(origin_as, list):
                    result["asn"] = f"AS{origin_as[0]}"

                org_name = _extract_org_from_entities(data.get("entities", []))
                if org_name:
                    result["organization"] = org_name
                    result["asn_name"] = org_name
                elif net_name:
                    result["organization"] = net_name
    except Exception as exc:
        result["error"] = f"Consulta RDAP de IP parcialmente indisponível: {str(exc)}"

    if result["asn"] == "Não identificado":
        cymru = _lookup_team_cymru_asn(primary_ip)
        if cymru:
            result["asn"] = cymru.get("asn", result["asn"])
            if cymru.get("country") and result["country"] in ("Não identificado", "Não informado pelo RIR"):
                result["country"] = cymru["country"]
            if cymru.get("bgp_prefix") and result["ip_range"] == "Não identificado":
                result["ip_range"] = cymru["bgp_prefix"]

    headers_lower = {k.lower(): str(v).lower() for k, v in (http_headers or {}).items()}
    raw_headers_lower = {k.lower(): str(v) for k, v in (http_headers or {}).items()}
    combined_text = " ".join(
        [
            result["organization"].lower(),
            result["network_operator"].lower(),
            " ".join(ptr_records or []).lower(),
            " ".join(ns_records or []).lower(),
            " ".join(f"{k}:{v}" for k, v in headers_lower.items()),
        ]
    )

    for cdn_name, sigs in CDN_SIGNATURES.items():
        matched = [s for s in sigs if s in headers_lower or s in combined_text]
        if matched:
            result["cdn_indicators"].append(
                f"Indício forte de {cdn_name} (assinaturas observadas: {', '.join(matched)})."
            )

    proxy_headers = ["via", "x-cache", "x-cache-status", "x-proxy-cache", "x-varnish", "x-served-by", "x-envoy-upstream-service-time"]
    for ph in proxy_headers:
        if ph in raw_headers_lower:
            result["reverse_proxy_indicators"].append(
                f"Cabeçalho intermediário '{ph}: {raw_headers_lower[ph]}' indica camada de cache/proxy reverso."
            )

    server_hdr = raw_headers_lower.get("server", "")
    if server_hdr:
        for proxy_srv in ("nginx", "envoy", "haproxy", "traefik", "cloudflare", "varnish", "openresty"):
            if proxy_srv in server_hdr.lower():
                result["reverse_proxy_indicators"].append(
                    f"Cabeçalho 'Server: {server_hdr}' frequentemente associado a proxy reverso/borda (estimativa)."
                )
                break

    return result


def _extract_org_from_entities(entities: list) -> str | None:
    for ent in entities:
        vcard = ent.get("vcardArray", [])
        if isinstance(vcard, list) and len(vcard) >= 2:
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    return str(item[3])
        nested = _extract_org_from_entities(ent.get("entities", []))
        if nested:
            return nested
    return None


def _lookup_team_cymru_asn(ip_addr: str) -> dict | None:
    import ipaddress
    import dns.resolver

    try:
        ip_obj = ipaddress.ip_address(ip_addr)
        if ip_obj.version != 4:
            return None
        reversed_octets = ".".join(reversed(ip_addr.split(".")))
        query = f"{reversed_octets}.origin.asn.cymru.com"
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = 3.0
        resolver.lifetime = 4.0
        ans = resolver.resolve(query, "TXT")
        for r in ans:
            txt = r.to_text().strip('"')
            parts = [p.strip() for p in txt.split("|")]
            if len(parts) >= 3:
                asn_num = parts[0].split()[0]
                return {
                    "asn": f"AS{asn_num}",
                    "bgp_prefix": parts[1],
                    "country": parts[2],
                }
    except Exception:
        return None
    return None
