import ipaddress
import re
import socket
import time
from collections import defaultdict
from urllib.parse import urlparse

DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,63}$"
)


class ValidationError(Exception):
    pass


def normalize_target(raw_target: str) -> dict:
    """
    Valida e normaliza a entrada do usuário (domínio, URL ou IP público).
    Bloqueia alvos internos, loopback, link-local, multicast e reservados (anti-SSRF).
    """
    if not raw_target or not isinstance(raw_target, str):
        raise ValidationError("Informe um domínio, URL ou endereço IP válido.")

    cleaned = raw_target.strip()
    if len(cleaned) > 255:
        raise ValidationError("O alvo informado excede o tamanho máximo permitido (255 caracteres).")

    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = parsed.hostname or ""
    else:
        host = cleaned.split("/")[0].split(":")[0].strip()

    host = host.rstrip(".").lower()
    if not host:
        raise ValidationError("Não foi possível extrair um host válido da entrada informada.")

    blocked_names = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
    if host in blocked_names or host.endswith(".local") or host.endswith(".internal") or host.endswith(".lan"):
        raise ValidationError("Acesso negado por política anti-SSRF: alvos locais ou internos não são permitidos.")

    try:
        ip_obj = ipaddress.ip_address(host)
        validate_public_ip(ip_obj)
        return {
            "input": raw_target.strip(),
            "host": str(ip_obj),
            "is_ip": True,
            "resolved_ips": [str(ip_obj)],
        }
    except ValueError:
        pass

    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValidationError("Domínio internacionalizado (IDN) inválido.")

    if not DOMAIN_REGEX.match(ascii_host):
        raise ValidationError(f"Formato de domínio inválido: '{host}'. Exemplo válido: exemplo.com.br")

    resolved_ips = resolve_and_validate_host(ascii_host)
    return {
        "input": raw_target.strip(),
        "host": ascii_host,
        "display_host": host,
        "is_ip": False,
        "resolved_ips": resolved_ips,
    }


def validate_public_ip(ip_obj: ipaddress._BaseAddress) -> None:
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise ValidationError(
            f"Bloqueio de segurança (Anti-SSRF): o endereço IP {ip_obj} pertence a uma faixa privada, local ou reservada."
        )


def resolve_and_validate_host(ascii_host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(ascii_host, None)
    except socket.gaierror:
        return []

    ips = []
    for info in infos:
        ip_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            validate_public_ip(ip_obj)
            if ip_str not in ips:
                ips.append(ip_str)
        except ValueError:
            continue
    return ips


class SimpleRateLimiter:
    def __init__(self, max_requests: int = 30, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, list[float]] = defaultdict(list)

    def check(self, client_id: str) -> bool:
        now = time.time()
        cutoff = now - self.window_seconds
        recent = [t for t in self._hits[client_id] if t > cutoff]
        if len(recent) >= self.max_requests:
            self._hits[client_id] = recent
            return False
        recent.append(now)
        self._hits[client_id] = recent
        return True
