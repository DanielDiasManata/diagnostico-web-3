import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient
from app.main import app
from app.core.database import init_db, save_scan_record, list_history, compare_scans
from app.core.security import normalize_target, ValidationError
from app.services.posture_scorer import compute_posture_score
from app.services.report_exporter import export_csv_bytes, export_json_bytes, export_pdf_bytes
from app.services.sanitizer import sanitize_report_for_sharing


def run_all_tests():
    print("[1/7] Testando validação de entrada e proteção anti-SSRF...")
    for blocked in ["127.0.0.1", "localhost", "192.168.1.1", "10.0.0.5", "172.16.0.1", "169.254.169.254"]:
        try:
            normalize_target(blocked)
            raise AssertionError(f"Falha: {blocked} deveria ter sido bloqueado pelo anti-SSRF!")
        except ValidationError:
            pass

    ok_ip = normalize_target("8.8.8.8")
    assert ok_ip["host"] == "8.8.8.8" and ok_ip["is_ip"] is True

    print("[2/7] Testando motor de score de postura e sanitizador de relatórios...")
    sample_avail = {
        "dns_resolved": True,
        "server_available": True,
        "http": {"reachable": True, "status_code": 301, "response_time_ms": 45.2, "final_url": "https://teste-utf8-çãõ.com.br/"},
        "https": {"reachable": True, "status_code": 200, "response_time_ms": 88.4, "final_url": "https://teste-utf8-çãõ.com.br/"},
    }
    sample_ssl = {
        "available": True,
        "valid": True,
        "issuer": "Let's Encrypt",
        "not_before": "2026-10-01",
        "not_after": "2026-12-30",
        "days_remaining": 22,
        "san_domains": ["teste-utf8-çãõ.com.br"],
        "tls_protocol": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384 (256 bits)",
        "serial_number": "AABBCC112233",
        "validation_issues": [],
    }
    sample_dns = {
        "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": ["10 mail.exemplo.com.br"]},
        "diagnostics": [{"nivel": "info", "registro": "AAAA", "mensagem": "Acentuação: áéíóú ç ã õ"}],
        "records_hash": "hash_v1",
    }
    sample_sec = {
        "security_headers": [
            {"header": "HSTS", "key": "strict-transport-security", "status": "presente", "value": "max-age=31536000", "description": "OK"}
        ],
        "technologies": [],
        "findings": [],
        "dnsbl": [],
        "external_reputation": [],
    }
    sample_email = {
        "applicable": True,
        "spf": {"present": True, "dns_lookups": 3, "dns_lookups_limit": 10, "within_rfc_limit": True, "all_policy": "-all"},
        "dmarc": {"present": True, "policy": "reject", "subdomain_policy": "reject", "percentage": "100", "rua_reporting": "mailto:dmarc@exemplo.com.br"},
        "mta_sts": {"present": False, "tls_rpt_present": False},
        "bimi": {"present": False},
        "recommendations": [],
    }
    sample_ports = {
        "skipped": False,
        "open_ports": [{"port": 80, "state": "Aberta", "service": "HTTP"}, {"port": 443, "state": "Aberta", "service": "HTTPS"}],
        "open_count": 2,
    }
    posture = compute_posture_score(sample_avail, sample_ssl, sample_dns, sample_sec, sample_email, sample_ports)
    assert 0 <= posture["total_score"] <= 100

    print("[3/7] Testando banco SQLite, histórico e comparação...")
    init_db()
    sample_report = {
        "target": "teste-utf8-çãõ.com.br",
        "timestamp": "2026-12-08T19:00:00+00:00",
        "overall_status": "SAUDÁVEL — OPERACIONAL",
        "posture_score": posture,
        "primary_ip": "93.184.216.34",
        "rdap": {
            "registrable_domain": "teste-utf8-çãõ.com.br",
            "registrar": "NIC.br / Registro.br",
            "created_at": "2020-01-01",
            "expires_at": "2030-01-01",
            "status": ["published"],
            "nameservers": ["ns1.exemplo.com.br"],
        },
        "dns": sample_dns,
        "email_security": sample_email,
        "ct_logs": {"applicable": True, "queried_domain": "exemplo.com.br", "total_entries": 2, "unique_subdomains_count": 1, "unique_subdomains": ["www.exemplo.com.br"], "recent_certificates": []},
        "availability": sample_avail,
        "ssl": sample_ssl,
        "hosting": {
            "ip": "93.184.216.34",
            "asn": "AS15133",
            "organization": "Edgecast Inc.",
            "ip_range": "93.184.216.0/24",
            "country": "US",
            "cdn_indicators": [],
            "reverse_proxy_indicators": [],
        },
        "security": sample_sec,
        "ports": sample_ports,
    }

    sanitized = sanitize_report_for_sharing(sample_report)
    assert "93.184.216.34" not in sanitized["primary_ip"]
    assert sanitized["sanitized_export"] is True

    id1 = save_scan_record(sample_report)
    sample_report_v2 = dict(sample_report)
    sample_report_v2["primary_ip"] = "93.184.216.99"
    id2 = save_scan_record(sample_report_v2)

    hist = list_history()
    assert len(hist) >= 2
    comp = compare_scans(id1, id2)
    assert comp["has_changes"] is True

    print("[4/7] Testando exportação PDF, CSV e JSON com acentuação e cedilha...")
    pdf_bytes = export_pdf_bytes(sample_report)
    assert pdf_bytes.startswith(b"%PDF-") and len(pdf_bytes) > 1500

    csv_bytes = export_csv_bytes(sample_report)
    csv_text = csv_bytes.decode("utf-8-sig")
    assert "Domínio Registrável" in csv_text
    assert "çãõ" in csv_text

    json_bytes = export_json_bytes(sample_report)
    json_text = json_bytes.decode("utf-8")
    assert "SAUDÁVEL" in json_text

    print("[5/7] Testando rotas HTTP FastAPI, PDF sanitizado e bloqueio sem autorização...")
    with TestClient(app) as client:
        r_html = client.get("/")
        assert r_html.status_code == 200
        assert "charset=utf-8" in r_html.headers.get("content-type", "").lower()

        r_unauth = client.post(
            "/api/scan/start",
            json={"target": "8.8.8.8", "scan_ports": True, "owner_authorized": False},
        )
        assert r_unauth.status_code == 400

        r_pdf = client.get(f"/api/export/{id1}/pdf")
        assert r_pdf.status_code == 200 and r_pdf.content.startswith(b"%PDF-")

        r_pdf_san = client.get(f"/api/export/{id1}/pdf?sanitized=true")
        assert r_pdf_san.status_code == 200 and r_pdf_san.content.startswith(b"%PDF-")

    print("[6/7] Testando porta TCP local controlada...")
    from app.modules.port_scanner import run_port_scan
    res_ports = asyncio.run(run_port_scan("127.0.0.1", mode="common", timeout=0.3, concurrency=20))
    assert res_ports["total_scanned"] == 34

    print("[7/7] Todos os testes obrigatórios concluídos com êxito!")


if __name__ == "__main__":
    run_all_tests()
