import asyncio
import socket
import time

COMMON_PORTS: dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPCbind",
    135: "MSRPC",
    139: "NetBIOS-SSN",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB / Microsoft-DS",
    465: "SMTPS",
    587: "SMTP Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle DB",
    2082: "cPanel",
    2083: "cPanel SSL",
    2086: "WHM",
    2087: "WHM SSL",
    3306: "MySQL / MariaDB",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy / Alt",
    8443: "HTTPS-Alt",
    9000: "SonarQube / PHP-FPM",
    27017: "MongoDB",
}


def identify_service(port: int) -> str:
    if port in COMMON_PORTS:
        return COMMON_PORTS[port]
    try:
        return socket.getservbyport(port, "tcp").upper()
    except OSError:
        return "Serviço não catalogado"


async def scan_single_port(host: str, port: int, timeout: float, semaphore: asyncio.Semaphore) -> tuple[int, str]:
    async with semaphore:
        try:
            conn = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(conn, timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return port, "open"
        except asyncio.TimeoutError:
            return port, "filtered"
        except ConnectionRefusedError:
            return port, "closed"
        except OSError:
            return port, "filtered"


async def run_port_scan(
    host: str,
    mode: str = "common",
    timeout: float = 1.0,
    concurrency: int = 100,
    progress_callback=None,
    cancel_event: asyncio.Event | None = None,
) -> dict:
    safe_timeout = max(0.2, min(5.0, float(timeout)))
    safe_concurrency = max(10, min(500, int(concurrency)))

    if mode == "full":
        ports_to_scan = list(range(1, 65536))
    else:
        ports_to_scan = sorted(COMMON_PORTS.keys())

    total_ports = len(ports_to_scan)
    semaphore = asyncio.Semaphore(safe_concurrency)

    open_ports = []
    closed_count = 0
    filtered_count = 0
    scanned_count = 0
    cancelled = False

    start_time = time.perf_counter()

    batch_size = 500 if mode == "full" else total_ports
    for i in range(0, total_ports, batch_size):
        if cancel_event and cancel_event.is_set():
            cancelled = True
            break

        batch = ports_to_scan[i : i + batch_size]
        tasks = [scan_single_port(host, p, safe_timeout, semaphore) for p in batch]

        for coro in asyncio.as_completed(tasks):
            if cancel_event and cancel_event.is_set():
                cancelled = True
                break
            port, state = await coro
            scanned_count += 1
            if state == "open":
                open_ports.append(
                    {
                        "port": port,
                        "protocol": "TCP",
                        "state": "Aberta",
                        "service": identify_service(port),
                    }
                )
            elif state == "closed":
                closed_count += 1
            else:
                filtered_count += 1

            if progress_callback and (scanned_count % 50 == 0 or scanned_count == total_ports):
                pct = round((scanned_count / total_ports) * 100, 1)
                await progress_callback(pct, f"Varredura TCP: {scanned_count}/{total_ports} portas verificadas...")

    duration_seconds = round(time.perf_counter() - start_time, 2)
    open_ports.sort(key=lambda x: x["port"])

    return {
        "mode": "Completa (1-65535)" if mode == "full" else "Portas Comuns",
        "total_scanned": scanned_count,
        "total_planned": total_ports,
        "cancelled": cancelled,
        "open_ports": open_ports,
        "open_count": len(open_ports),
        "closed_count": closed_count,
        "filtered_count": filtered_count,
        "timeout_seconds": safe_timeout,
        "concurrency": safe_concurrency,
        "duration_seconds": duration_seconds,
    }
