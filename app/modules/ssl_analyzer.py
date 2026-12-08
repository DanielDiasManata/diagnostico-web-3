import socket
import ssl
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.backends import default_backend


def analyze_ssl(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    result = {
        "available": False,
        "valid": False,
        "issuer": "Não disponível",
        "subject": "Não disponível",
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "san_domains": [],
        "tls_protocol": None,
        "cipher_suite": None,
        "serial_number": None,
        "validation_issues": [],
        "error": None,
    }

    strict_valid = False
    try:
        ctx_strict = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx_strict.wrap_socket(sock, server_hostname=host) as ssock:
                strict_valid = True
                result["tls_protocol"] = ssock.version()
                cipher = ssock.cipher()
                if cipher:
                    result["cipher_suite"] = f"{cipher[0]} ({cipher[2]} bits)"
                der_cert = ssock.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as verr:
        result["validation_issues"].append(f"Falha na verificação de confiança/cadeia/domínio: {verr.verify_message}")
        der_cert = None
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        result["error"] = f"Não foi possível estabelecer conexão TLS na porta {port}: {str(exc)}"
        return result

    if der_cert is None:
        try:
            ctx_unverified = ssl.create_default_context()
            ctx_unverified.check_hostname = False
            ctx_unverified.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx_unverified.wrap_socket(sock, server_hostname=host) as ssock:
                    result["tls_protocol"] = ssock.version()
                    cipher = ssock.cipher()
                    if cipher:
                        result["cipher_suite"] = f"{cipher[0]} ({cipher[2]} bits)"
                    der_cert = ssock.getpeercert(binary_form=True)
        except Exception as exc:
            result["error"] = f"Erro ao obter certificado do servidor: {str(exc)}"
            return result

    if not der_cert:
        result["error"] = "O servidor não apresentou certificado X.509."
        return result

    try:
        cert = x509.load_der_x509_certificate(der_cert, default_backend())
        result["available"] = True

        issuer_parts = [f"{attr.oid._name}={attr.value}" for attr in cert.issuer]
        subject_parts = [f"{attr.oid._name}={attr.value}" for attr in cert.subject]
        result["issuer"] = ", ".join(issuer_parts) if issuer_parts else "Desconhecido"
        result["subject"] = ", ".join(subject_parts) if subject_parts else "Desconhecido"
        result["serial_number"] = format(cert.serial_number, "x").upper()

        now = datetime.now(timezone.utc)
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc

        result["not_before"] = not_before.isoformat()
        result["not_after"] = not_after.isoformat()
        days_rem = (not_after - now).days
        result["days_remaining"] = days_rem

        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            result["san_domains"] = ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            result["san_domains"] = []

        if now < not_before:
            result["validation_issues"].append("Certificado ainda não entrou em vigência.")
        if now > not_after:
            result["validation_issues"].append("Certificado expirado.")
        elif days_rem <= 15:
            result["validation_issues"].append(f"Certificado próximo do vencimento ({days_rem} dias restantes).")

        if result["tls_protocol"] in ("TLSv1", "TLSv1.1", "SSLv3"):
            result["validation_issues"].append(
                f"Protocolo obsoleto negociado ({result['tls_protocol']}). Recomenda-se TLS 1.2 ou TLS 1.3."
            )

        result["valid"] = bool(strict_valid and not_before <= now <= not_after)
    except Exception as exc:
        result["error"] = f"Erro ao decodificar certificado X.509: {str(exc)}"

    return result
