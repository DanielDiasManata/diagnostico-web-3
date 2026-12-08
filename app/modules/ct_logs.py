from datetime import datetime
import httpx


async def analyze_certificate_transparency(host: str, is_ip: bool = False) -> dict:
    if is_ip:
        return {
            "applicable": False,
            "source": "crt.sh (Certificate Transparency)",
            "total_entries": 0,
            "unique_subdomains": [],
            "recent_certificates": [],
            "error": None,
        }

    parts = host.lower().strip(".").split(".")
    base_domain = ".".join(parts[-3:]) if len(parts) >= 3 and parts[-1] == "br" and parts[-2] in ("com", "org", "net", "gov", "edu", "mil", "ind", "inf") else (".".join(parts[-2:]) if len(parts) >= 2 else host)

    url = f"https://crt.sh/?q=%25.{base_domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            resp = await client.get(url, headers={"Accept": "application/json", "User-Agent": "DiagnosticoWeb/3.1"})
            if resp.status_code != 200:
                return {
                    "applicable": True,
                    "queried_domain": base_domain,
                    "source": "crt.sh (Certificate Transparency)",
                    "total_entries": 0,
                    "unique_subdomains": [],
                    "recent_certificates": [],
                    "error": f"Consulta passiva CT Logs indisponível temporariamente (HTTP {resp.status_code}).",
                }
            data = resp.json()
            if not isinstance(data, list):
                data = []
    except Exception as exc:
        return {
            "applicable": True,
            "queried_domain": base_domain,
            "source": "crt.sh (Certificate Transparency)",
            "total_entries": 0,
            "unique_subdomains": [],
            "recent_certificates": [],
            "error": f"Tempo limite ou falha ao consultar logs públicos crt.sh: {str(exc)}",
        }

    subdomains: set[str] = set()
    seen_serials: set[str] = set()
    recent_certs: list[dict] = []

    sorted_data = sorted(data, key=lambda x: str(x.get("entry_timestamp") or x.get("not_before") or ""), reverse=True)

    for entry in sorted_data:
        name_val = str(entry.get("name_value") or "")
        for line in name_val.splitlines():
            clean = line.strip().lower().lstrip("*.")
            if clean and (clean == base_domain or clean.endswith("." + base_domain)):
                subdomains.add(clean)

        serial = str(entry.get("serial_number") or entry.get("id") or "")
        if serial and serial not in seen_serials and len(recent_certs) < 12:
            seen_serials.add(serial)
            issuer_raw = str(entry.get("issuer_name") or "Desconhecido")
            cn_match = [seg.split("=", 1)[1] for seg in issuer_raw.split(",") if seg.strip().startswith("CN=")]
            issuer_short = cn_match[0] if cn_match else issuer_raw[:60]
            recent_certs.append(
                {
                    "common_name": str(entry.get("common_name") or ""),
                    "issuer": issuer_short,
                    "not_before": str(entry.get("not_before") or "")[:10],
                    "not_after": str(entry.get("not_after") or "")[:10],
                    "entry_timestamp": str(entry.get("entry_timestamp") or "")[:19],
                }
            )

    sorted_subs = sorted(subdomains)
    return {
        "applicable": True,
        "queried_domain": base_domain,
        "source": "crt.sh (Certificate Transparency Logs)",
        "total_entries": len(data),
        "unique_subdomains_count": len(sorted_subs),
        "unique_subdomains": sorted_subs[:60],
        "recent_certificates": recent_certs,
        "error": None,
    }
