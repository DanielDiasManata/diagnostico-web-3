import asyncio
from datetime import datetime, timezone
from app.core.database import get_settings, record_monitor_run, save_scan_record
from app.core.security import normalize_target
from app.modules.availability import analyze_availability
from app.modules.ct_logs import analyze_certificate_transparency
from app.modules.dns_analyzer import analyze_dns
from app.modules.domain_rdap import analyze_domain_rdap
from app.modules.email_security import analyze_email_security
from app.modules.hosting_analyzer import analyze_hosting
from app.modules.port_scanner import run_port_scan
from app.modules.security_reputation import analyze_security_and_reputation
from app.modules.ssl_analyzer import analyze_ssl
from app.services.posture_scorer import compute_posture_score


async def execute_full_diagnostic(
    raw_target: str,
    scan_ports: bool = True,
    port_mode: str = "common",
    port_timeout: float = 1.0,
    port_concurrency: int = 100,
    owner_authorized: bool = False,
    progress_callback=None,
    cancel_event: asyncio.Event | None = None,
    save_to_history: bool = True,
) -> dict:
    async def notify(pct: float, msg: str):
        if progress_callback:
            await progress_callback(pct, msg)

    await notify(5, "Validando alvo e aplicando políticas de segurança (anti-SSRF)...")
    target_info = normalize_target(raw_target)
    host = target_info["host"]
    is_ip = target_info["is_ip"]
    resolved_ips = target_info["resolved_ips"]

    await notify(14, f"Consultando registros DNS e DNS reverso PTR para {host}...")
    dns_result = await asyncio.to_thread(analyze_dns, host, is_ip, resolved_ips)

    a_records = dns_result["records"].get("A", [])
    aaaa_records = dns_result["records"].get("AAAA", [])
    all_ips = list(dict.fromkeys(a_records + aaaa_records + resolved_ips))
    primary_ip = all_ips[0] if all_ips else None

    await notify(24, "Auditando autenticação de e-mail (SPF RFC 7208, DMARC, MTA-STS e BIMI)...")
    email_sec_result = await asyncio.to_thread(analyze_email_security, host, is_ip, dns_result["records"])

    await notify(34, "Consultando registro RDAP e transparência de certificados (CT Logs)...")
    rdap_result, ct_logs_result = await asyncio.gather(
        analyze_domain_rdap(host, is_ip=is_ip),
        analyze_certificate_transparency(host, is_ip=is_ip),
    )

    await notify(48, "Verificando disponibilidade HTTP/HTTPS, redirecionamentos e cabeçalhos...")
    availability_result = await analyze_availability(host, all_ips)

    await notify(62, "Inspecionando certificado SSL/TLS, protocolos e cifras...")
    if primary_ip:
        ssl_result = await asyncio.to_thread(analyze_ssl, host, 443, 8.0)
    else:
        ssl_result = {
            "available": False,
            "valid": False,
            "error": "Sem endereço IP resolvido para handshake SSL/TLS.",
            "validation_issues": [],
        }

    await notify(72, "Identificando ASN, provedor de hospedagem, CDN e proxy reverso...")
    https_headers = availability_result.get("https", {}).get("headers", {})
    http_headers = availability_result.get("http", {}).get("headers", {})
    hosting_result = await analyze_hosting(
        primary_ip=primary_ip,
        http_headers=https_headers or http_headers,
        ptr_records=dns_result["records"].get("PTR", []),
        ns_records=dns_result["records"].get("NS", []),
    )

    await notify(82, "Auditando cabeçalhos de segurança, listas DNSBL e reputação...")
    settings = get_settings()
    security_result = await analyze_security_and_reputation(
        host=host,
        primary_ip=primary_ip,
        http_headers=http_headers,
        https_headers=https_headers,
        ssl_info=ssl_result,
        dns_info=dns_result,
        settings=settings,
    )

    if scan_ports and primary_ip:
        if not owner_authorized:
            ports_result = {
                "skipped": True,
                "reason": "Varredura de portas não executada: confirmação de autorização do proprietário é obrigatória.",
                "open_ports": [],
                "open_count": 0,
            }
        else:
            await notify(88, f"Iniciando varredura TCP ({'1-65535' if port_mode == 'full' else 'portas comuns'})...")

            async def port_cb(sub_pct: float, sub_msg: str):
                mapped = 88 + (sub_pct * 0.10)
                await notify(round(mapped, 1), sub_msg)

            ports_result = await run_port_scan(
                host=primary_ip,
                mode=port_mode,
                timeout=port_timeout,
                concurrency=port_concurrency,
                progress_callback=port_cb,
                cancel_event=cancel_event,
            )
    else:
        ports_result = {
            "skipped": True,
            "reason": "Varredura de portas desmarcada ou host sem IP resolvido.",
            "open_ports": [],
            "open_count": 0,
        }

    posture_score = compute_posture_score(
        availability=availability_result,
        ssl_info=ssl_result,
        dns_info=dns_result,
        security_info=security_result,
        email_sec=email_sec_result,
        ports_info=ports_result,
    )
    overall_status = _compute_overall_status(availability_result, ssl_result, dns_result, security_result)

    report = {
        "target": target_info.get("display_host", host),
        "ascii_host": host,
        "is_ip": is_ip,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "overall_status": overall_status,
        "posture_score": posture_score,
        "primary_ip": primary_ip,
        "resolved_ips": all_ips,
        "rdap": rdap_result,
        "dns": dns_result,
        "email_security": email_sec_result,
        "ct_logs": ct_logs_result,
        "availability": availability_result,
        "ssl": ssl_result,
        "hosting": hosting_result,
        "security": security_result,
        "ports": ports_result,
    }

    if save_to_history:
        scan_id = save_scan_record(report)
        report["scan_id"] = scan_id
        record_monitor_run(report["target"], report)

    await notify(100, "Diagnóstico concluído com sucesso.")
    return report


def _compute_overall_status(avail: dict, ssl_d: dict, dns_d: dict, sec_d: dict) -> str:
    if not avail.get("dns_resolved"):
        return "CRÍTICO — DOMÍNIO SEM RESOLUÇÃO DNS"
    if not avail.get("server_available"):
        return "CRÍTICO — SERVIDOR INDISPONÍVEL (HTTP/HTTPS)"
    if ssl_d.get("available") and not ssl_d.get("valid"):
        return "ALERTA — CERTIFICADO SSL/TLS COM PROBLEMAS"
    has_dns_err = any(d.get("nivel") == "erro" for d in dns_d.get("diagnostics", []))
    has_dnsbl = any(b.get("status") == "listado" for b in sec_d.get("dnsbl", []))
    if has_dns_err or has_dnsbl:
        return "ALERTA — INCONSISTÊNCIAS DE DNS OU REPUTAÇÃO"
    return "SAUDÁVEL — OPERACIONAL"
