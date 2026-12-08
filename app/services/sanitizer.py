import copy
import re


def sanitize_report_for_sharing(report: dict) -> dict:
    clean = copy.deepcopy(report)
    ip_map: dict[str, str] = {}

    def mask_ip(ip_str: str) -> str:
        if not ip_str:
            return ip_str
        if ip_str not in ip_map:
            idx = len(ip_map) + 1
            if ":" in ip_str:
                ip_map[ip_str] = f"2001:db8::redacted:{idx}"
            else:
                parts = ip_str.split(".")
                prefix = ".".join(parts[:2]) if len(parts) == 4 else "198.51"
                ip_map[ip_str] = f"{prefix}.xxx.xxx (#{idx})"
        return ip_map[ip_str]

    if clean.get("primary_ip"):
        clean["primary_ip"] = mask_ip(clean["primary_ip"])

    if isinstance(clean.get("resolved_ips"), list):
        clean["resolved_ips"] = [mask_ip(ip) for ip in clean["resolved_ips"]]

    dns_recs = clean.get("dns", {}).get("records", {})
    for key in ("A", "AAAA"):
        if isinstance(dns_recs.get(key), list):
            dns_recs[key] = [mask_ip(ip) for ip in dns_recs[key]]

    if isinstance(dns_recs.get("PTR"), list):
        dns_recs["PTR"] = [re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[IP-SANITIZADO]", item) for item in dns_recs["PTR"]]

    hosting = clean.get("hosting", {})
    if hosting.get("ip"):
        hosting["ip"] = mask_ip(hosting["ip"])
    if hosting.get("ip_range"):
        hosting["ip_range"] = "[BLOCO-CIDR-SANITIZADO]"

    ssl_d = clean.get("ssl", {})
    if ssl_d.get("serial_number"):
        ssl_d["serial_number"] = "[SERIAL-SANITIZADO]"

    clean["sanitized_export"] = True
    clean["sanitization_notice"] = "Relatório sanitizado automaticamente para compartilhamento seguro (IPs, blocos CIDR e números de série mascarados)."
    return clean
