import re
import unicodedata

def _ascii_header_part(val: str) -> str:
    n = unicodedata.normalize("NFKD", str(val or ""))
    a = n.encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[A-Za-z0-9._-]+", "_", a).strip("._") or "item"

import asyncio
import json
import os
import sys
if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass
import socket
import threading
import time
import uuid
import webbrowser
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from app.core.database import (
    add_monitored_target,
    compare_scans,
    delete_monitored_target,
    get_history_item,
    get_settings,
    init_db,
    list_history,
    list_monitor_alerts,
    list_monitored_targets,
    toggle_monitored_target,
    update_settings,
)
from app.core.security import SimpleRateLimiter, ValidationError, normalize_target
from app.services.orchestrator import execute_full_diagnostic
from app.services.report_exporter import export_csv_bytes, export_json_bytes, export_pdf_bytes
from app.services.sanitizer import sanitize_report_for_sharing

BASE_DIR = Path(__file__).resolve().parents[1]
TEMPLATES_DIR = BASE_DIR / "frontend" / "templates"
STATIC_DIR = BASE_DIR / "frontend" / "static"

rate_limiter = SimpleRateLimiter(max_requests=40, window_seconds=60)
ACTIVE_JOBS: dict[str, dict] = {}


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=255)
    scan_ports: bool = True
    port_mode: str = Field(default="common", pattern="^(common|full)$")
    port_timeout: float = Field(default=1.0, ge=0.2, le=5.0)
    port_concurrency: int = Field(default=100, ge=10, le=500)
    owner_authorized: bool = False


class MonitorAddRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=255)
    interval_minutes: int = Field(default=60, ge=5, le=1440)


class MonitorToggleRequest(BaseModel):
    enabled: bool


class SettingsUpdateRequest(BaseModel):
    auto_monitor_enabled: str | None = None
    default_monitor_interval: str | None = None
    abuseipdb_api_key: str | None = None
    virustotal_api_key: str | None = None


async def _background_monitor_loop():
    while True:
        try:
            await asyncio.sleep(30)
            settings = get_settings()
            if settings.get("auto_monitor_enabled") != "true":
                continue
            targets = list_monitored_targets()
            now = time.time()
            for item in targets:
                if not item["enabled"]:
                    continue
                last_chk = item["last_checked_at"]
                interval_sec = int(item["interval_minutes"]) * 60
                due = True
                if last_chk:
                    from datetime import datetime

                    try:
                        dt = datetime.fromisoformat(last_chk)
                        if (now - dt.timestamp()) < interval_sec:
                            due = False
                    except Exception:
                        due = True
                if due:
                    try:
                        await execute_full_diagnostic(
                            raw_target=item["target"],
                            scan_ports=False,
                            owner_authorized=False,
                            save_to_history=True,
                        )
                    except Exception:
                        pass
        except asyncio.CancelledError:
            break
        except Exception:
            await asyncio.sleep(15)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    monitor_task = asyncio.create_task(_background_monitor_loop())
    yield
    monitor_task.cancel()


app = FastAPI(
    title="Diagnóstico Web 3.0",
    description="Plataforma Profissional de Diagnóstico de Domínios, DNS, Portas TCP, SSL/TLS, Hospedagem e Segurança.",
    version="3.0.0",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


@app.middleware("http")
async def enforce_utf8_and_security_headers(request: Request, call_next):
    response = await call_next(request)
    content_type = response.headers.get("content-type", "")
    if content_type.startswith("text/html") and "charset" not in content_type.lower():
        response.headers["content-type"] = "text/html; charset=utf-8"
    elif content_type.startswith("application/json") and "charset" not in content_type.lower():
        response.headers["content-type"] = "application/json; charset=utf-8"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    return response


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {"request": request})


@app.get("/api/health")
async def health():
    return {"status": "ok", "app": "Diagnóstico Web 3.0", "encoding": "UTF-8"}


@app.post("/api/scan/start")
async def start_scan(payload: ScanRequest, request: Request):
    client_ip = request.client.host if request.client else "127.0.0.1"
    if not rate_limiter.check(client_ip):
        raise HTTPException(status_code=429, detail="Limite de consultas por minuto excedido. Aguarde alguns segundos.")

    if payload.scan_ports and not payload.owner_authorized:
        raise HTTPException(
            status_code=400,
            detail="É obrigatório confirmar que você possui autorização do proprietário do ativo antes de executar varredura de portas.",
        )

    try:
        normalize_target(payload.target)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    job_id = str(uuid.uuid4())
    queue: asyncio.Queue = asyncio.Queue()
    cancel_event = asyncio.Event()

    ACTIVE_JOBS[job_id] = {
        "status": "running",
        "progress": 0,
        "message": "Inicializando diagnóstico...",
        "queue": queue,
        "cancel_event": cancel_event,
        "result": None,
        "error": None,
    }

    async def progress_cb(pct: float, msg: str):
        ACTIVE_JOBS[job_id]["progress"] = pct
        ACTIVE_JOBS[job_id]["message"] = msg
        await queue.put({"type": "progress", "progress": pct, "message": msg})

    async def worker():
        try:
            res = await execute_full_diagnostic(
                raw_target=payload.target,
                scan_ports=payload.scan_ports,
                port_mode=payload.port_mode,
                port_timeout=payload.port_timeout,
                port_concurrency=payload.port_concurrency,
                owner_authorized=payload.owner_authorized,
                progress_callback=progress_cb,
                cancel_event=cancel_event,
                save_to_history=True,
            )
            ACTIVE_JOBS[job_id]["status"] = "completed"
            ACTIVE_JOBS[job_id]["result"] = res
            await queue.put({"type": "completed", "result": res})
        except ValidationError as verr:
            ACTIVE_JOBS[job_id]["status"] = "error"
            ACTIVE_JOBS[job_id]["error"] = str(verr)
            await queue.put({"type": "error", "message": str(verr)})
        except Exception as exc:
            ACTIVE_JOBS[job_id]["status"] = "error"
            ACTIVE_JOBS[job_id]["error"] = f"Erro durante diagnóstico: {str(exc)}"
            await queue.put({"type": "error", "message": f"Erro durante diagnóstico: {str(exc)}"})

    asyncio.create_task(worker())
    return {"job_id": job_id}


@app.get("/api/scan/stream/{job_id}")
async def stream_scan(job_id: str):
    job = ACTIVE_JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Tarefa de diagnóstico não encontrada.")

    async def event_generator():
        queue: asyncio.Queue = job["queue"]
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=20.0)
                yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
                if event.get("type") in ("completed", "error"):
                    break
            except asyncio.TimeoutError:
                yield f"data: {json.dumps({'type': 'ping'})}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream; charset=utf-8",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/scan/cancel/{job_id}")
async def cancel_scan(job_id: str):
    job = ACTIVE_JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Tarefa não encontrada.")
    job["cancel_event"].set()
    return {"status": "cancelling"}


@app.get("/api/history")
async def api_list_history(target: str | None = None, limit: int = 50):
    return {"items": list_history(target=target, limit=limit)}


@app.get("/api/history/{scan_id}")
async def api_get_history(scan_id: int):
    item = get_history_item(scan_id)
    if not item:
        raise HTTPException(status_code=404, detail="Registro não encontrado.")
    return item


@app.get("/api/history/compare/{id_a}/{id_b}")
async def api_compare_history(id_a: int, id_b: int):
    try:
        return compare_scans(id_a, id_b)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/export/{scan_id}/{fmt}")
async def api_export_report(scan_id: int, fmt: str, sanitized: bool = False):
    item = get_history_item(scan_id)
    if not item:
        raise HTTPException(status_code=404, detail="Diagnóstico não encontrado para exportação.")

    report = sanitize_report_for_sharing(item["report"]) if sanitized else item["report"]
    suffix = "_sanitizado" if sanitized else ""
    safe_name = report.get("target", "relatorio").replace(".", "_").replace(":", "_") + suffix

    if fmt == "json":
        content = export_json_bytes(report)
        return Response(
            content=content,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="diagnostico_{safe_name}_{scan_id}.json"'},
        )
    elif fmt == "csv":
        content = export_csv_bytes(report)
        return Response(
            content=content,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="diagnostico_{safe_name}_{scan_id}.csv"'},
        )
    elif fmt == "pdf":
        content = export_pdf_bytes(report)
        return Response(
            content=content,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="diagnostico_{_ascii_header_part(safe_name)}_{scan_id}.pdf"'},
        )
    else:
        raise HTTPException(status_code=400, detail="Formato inválido. Utilize pdf, csv ou json.")


@app.get("/api/monitor")
async def api_get_monitor():
    return {
        "targets": list_monitored_targets(),
        "alerts": list_monitor_alerts(limit=40),
    }


@app.post("/api/monitor")
async def api_add_monitor(payload: MonitorAddRequest):
    try:
        norm = normalize_target(payload.target)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    created = add_monitored_target(norm.get("display_host", norm["host"]), payload.interval_minutes)
    return {"target": created}


@app.patch("/api/monitor/{target_id}")
async def api_toggle_monitor(target_id: int, payload: MonitorToggleRequest):
    toggle_monitored_target(target_id, payload.enabled)
    return {"status": "ok"}


@app.delete("/api/monitor/{target_id}")
async def api_delete_monitor(target_id: int):
    delete_monitored_target(target_id)
    return {"status": "deleted"}


@app.post("/api/monitor/run/{target_id}")
async def api_run_monitor_now(target_id: int):
    targets = list_monitored_targets()
    found = next((t for t in targets if t["id"] == target_id), None)
    if not found:
        raise HTTPException(status_code=404, detail="Domínio monitorado não encontrado.")
    report = await execute_full_diagnostic(
        raw_target=found["target"],
        scan_ports=False,
        owner_authorized=False,
        save_to_history=True,
    )
    return {"status": "ok", "scan_id": report.get("scan_id"), "overall_status": report.get("overall_status")}


@app.get("/api/settings")
async def api_get_settings():
    return get_settings()


@app.post("/api/settings")
async def api_update_settings(payload: SettingsUpdateRequest):
    updates = {k: v for k, v in payload.model_dump().items() if v is not None}
    return update_settings(updates)


def _find_free_port(preferred: int = 8765) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", preferred)) != 0:
            return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _open_browser_when_ready(url: str):
    time.sleep(1.3)
    try:
        webbrowser.open(url)
    except Exception:
        pass


if __name__ == "__main__":
    host_bind = "127.0.0.1"
    port_bind = _find_free_port(8765)
    app_url = f"http://{host_bind}:{port_bind}"
    print(f"[INFO] Servidor local iniciado em {app_url}")
    if os.environ.get("DW_NO_BROWSER") != "1":
        threading.Thread(target=_open_browser_when_ready, args=(app_url,), daemon=True).start()
    uvicorn.run(app, host=host_bind, port=port_bind, log_level="warning")
