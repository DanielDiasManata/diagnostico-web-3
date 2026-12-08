import time
import httpx


async def check_scheme(url: str, timeout: float = 10.0) -> dict:
    result = {
        "url": url,
        "reachable": False,
        "status_code": None,
        "reason": None,
        "response_time_ms": None,
        "redirects": [],
        "final_url": url,
        "headers": {},
        "error": None,
    }
    start = time.perf_counter()
    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            max_redirects=10,
            verify=False,
        ) as client:
            resp = await client.get(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (compatible; DiagnosticoWeb/3.0; +http://127.0.0.1)",
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                },
            )
            elapsed = round((time.perf_counter() - start) * 1000, 2)
            result["reachable"] = True
            result["status_code"] = resp.status_code
            result["reason"] = resp.reason_phrase
            result["response_time_ms"] = elapsed
            result["final_url"] = str(resp.url)
            result["headers"] = dict(resp.headers)
            result["redirects"] = [
                {"status_code": r.status_code, "url": str(r.url), "location": r.headers.get("location", "")}
                for r in resp.history
            ]
    except httpx.ConnectTimeout:
        result["error"] = "Tempo limite de conexão esgotado (ConnectTimeout)."
    except httpx.ReadTimeout:
        result["error"] = "Servidor aceitou conexão, mas demorou para responder (ReadTimeout)."
    except httpx.ConnectError as exc:
        result["error"] = f"Falha de conexão TCP/TLS: {str(exc)}"
    except httpx.TooManyRedirects:
        result["error"] = "Loop de redirecionamento detectado (excesso de redirecionamentos)."
    except Exception as exc:
        result["error"] = f"Erro inesperado na requisição: {str(exc)}"
    return result


async def analyze_availability(host: str, resolved_ips: list[str]) -> dict:
    dns_resolved = len(resolved_ips) > 0
    if not dns_resolved:
        return {
            "dns_resolved": False,
            "server_available": False,
            "http": {
                "url": f"http://{host}",
                "reachable": False,
                "error": "Resolução DNS falhou — não há endereço IP para conectar.",
            },
            "https": {
                "url": f"https://{host}",
                "reachable": False,
                "error": "Resolução DNS falhou — não há endereço IP para conectar.",
            },
        }

    http_res = await check_scheme(f"http://{host}")
    https_res = await check_scheme(f"https://{host}")

    server_available = bool(http_res["reachable"] or https_res["reachable"])
    return {
        "dns_resolved": True,
        "server_available": server_available,
        "http": http_res,
        "https": https_res,
    }
