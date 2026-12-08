import httpx


def extract_registrable_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return host
    multi_tlds = {"com.br", "net.br", "org.br", "gov.br", "edu.br", "ind.br", "co.uk", "org.uk", "com.au"}
    last_two = ".".join(parts[-2:])
    if last_two in multi_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


async def analyze_domain_rdap(host: str, is_ip: bool = False) -> dict:
    result = {
        "queried_target": host,
        "registrable_domain": host if is_ip else extract_registrable_domain(host),
        "exists": False,
        "registrar": "Não informado",
        "created_at": "Não disponível",
        "expires_at": "Não disponível",
        "updated_at": "Não disponível",
        "status": [],
        "nameservers": [],
        "rdap_source": None,
        "registry_infrastructure": {},
        "raw_notices": [],
        "error": None,
    }

    if is_ip:
        result["error"] = "Consulta RDAP de domínio não aplicável diretamente a endereço IP puro (ver seção Hospedagem/ASN)."
        return result

    domain = result["registrable_domain"]
    rdap_url = f"https://rdap.org/domain/{domain}"

    try:
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=True) as client:
            resp = await client.get(
                rdap_url,
                headers={"Accept": "application/rdap+json, application/json", "User-Agent": "DiagnosticoWeb/3.0"},
            )
            result["rdap_source"] = str(resp.url)

            if resp.status_code == 404:
                result["exists"] = False
                result["error"] = f"Domínio '{domain}' não encontrado na base RDAP pública (pode estar disponível para registro)."
                return result

            if resp.status_code >= 400:
                result["error"] = f"Servidor RDAP retornou status HTTP {resp.status_code}."
                return result

            data = resp.json()
            result["exists"] = True
            result["status"] = data.get("status", [])

            for ev in data.get("events", []):
                action = ev.get("eventAction", "")
                date_val = ev.get("eventDate", "")
                if action == "registration":
                    result["created_at"] = date_val
                elif action == "expiration":
                    result["expires_at"] = date_val
                elif action in ("last changed", "last update of RDAP database"):
                    result["updated_at"] = date_val

            ns_list = []
            for ns in data.get("nameservers", []):
                ldh = ns.get("ldhName")
                if ldh:
                    ns_list.append(ldh.lower())
            result["nameservers"] = ns_list

            for ent in data.get("entities", []):
                roles = ent.get("roles", [])
                vcard = ent.get("vcardArray", [])
                fn_name = _extract_vcard_fn(vcard)
                if "registrar" in roles and fn_name:
                    result["registrar"] = fn_name
                elif "registrant" in roles and fn_name and result["registrar"] == "Não informado":
                    result["registry_infrastructure"]["entidade_titular"] = fn_name

            if domain.endswith(".br") and result["registrar"] == "Não informado":
                result["registrar"] = "NIC.br / Registro.br (Domínio .br)"

            result["registry_infrastructure"]["handle"] = data.get("handle", "N/D")
            result["registry_infrastructure"]["ldhName"] = data.get("ldhName", domain)
            result["registry_infrastructure"]["unicodeName"] = data.get("unicodeName", domain)
            secure_dns = data.get("secureDNS", {})
            result["registry_infrastructure"]["dnssec_assinado"] = (
                "Sim (DS/Key presente)" if secure_dns.get("delegationSigned") else "Não identificado"
            )
            result["registry_infrastructure"]["servidor_rdap"] = result["rdap_source"]

            notices = []
            for n in data.get("notices", [])[:3]:
                title = n.get("title")
                if title:
                    notices.append(title)
            result["raw_notices"] = notices

    except httpx.TimeoutException:
        result["error"] = "Tempo limite excedido ao consultar o servidor RDAP."
    except Exception as exc:
        result["error"] = f"Falha na consulta RDAP: {str(exc)}"

    return result


def _extract_vcard_fn(vcard_array: list) -> str | None:
    if not isinstance(vcard_array, list) or len(vcard_array) < 2:
        return None
    for item in vcard_array[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
            return str(item[3])
    return None
