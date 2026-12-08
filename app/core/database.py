import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[2] / "data" / "diagnostico_web.db"


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db() -> None:
    conn = get_connection()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                created_at TEXT NOT NULL,
                status_summary TEXT NOT NULL,
                primary_ip TEXT,
                http_status INTEGER,
                ssl_days_remaining INTEGER,
                dns_hash TEXT,
                full_report_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_scan_history_target ON scan_history(target);
            CREATE INDEX IF NOT EXISTS idx_scan_history_created ON scan_history(created_at DESC);

            CREATE TABLE IF NOT EXISTS monitored_targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT UNIQUE NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                interval_minutes INTEGER NOT NULL DEFAULT 60,
                last_checked_at TEXT,
                last_ip TEXT,
                last_dns_hash TEXT,
                last_ssl_days INTEGER,
                last_http_status INTEGER,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS monitor_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        defaults = {
            "auto_monitor_enabled": "false",
            "default_monitor_interval": "60",
            "abuseipdb_api_key": "",
            "virustotal_api_key": "",
        }
        for k, v in defaults.items():
            conn.execute(
                "INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)", (k, v)
            )
        conn.commit()
    finally:
        conn.close()


def get_settings() -> dict[str, str]:
    conn = get_connection()
    try:
        rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
        return {r["key"]: r["value"] for r in rows}
    finally:
        conn.close()


def update_settings(updates: dict[str, str]) -> dict[str, str]:
    conn = get_connection()
    try:
        for k, v in updates.items():
            conn.execute(
                "INSERT INTO app_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (k, str(v)),
            )
        conn.commit()
        return get_settings()
    finally:
        conn.close()


def save_scan_record(report: dict) -> int:
    conn = get_connection()
    try:
        target = report.get("target", "")
        created_at = report.get("timestamp", datetime.now(timezone.utc).isoformat())
        summary = report.get("overall_status", "CONCLUÍDO")
        primary_ip = report.get("primary_ip")
        http_status = report.get("availability", {}).get("https", {}).get("status_code") or report.get(
            "availability", {}
        ).get("http", {}).get("status_code")
        ssl_days = report.get("ssl", {}).get("days_remaining")
        dns_hash = report.get("dns", {}).get("records_hash", "")

        cur = conn.execute(
            """
            INSERT INTO scan_history (
                target, created_at, status_summary, primary_ip, http_status, ssl_days_remaining, dns_hash, full_report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                target,
                created_at,
                summary,
                primary_ip,
                http_status,
                ssl_days,
                dns_hash,
                json.dumps(report, ensure_ascii=False),
            ),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def list_history(target: str | None = None, limit: int = 50) -> list[dict]:
    conn = get_connection()
    try:
        if target:
            rows = conn.execute(
                """
                SELECT id, target, created_at, status_summary, primary_ip, http_status, ssl_days_remaining, dns_hash
                FROM scan_history WHERE target = ? ORDER BY id DESC LIMIT ?
                """,
                (target.lower().strip(), limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, target, created_at, status_summary, primary_ip, http_status, ssl_days_remaining, dns_hash
                FROM scan_history ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_history_item(scan_id: int) -> dict | None:
    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        item = dict(row)
        item["report"] = json.loads(item["full_report_json"])
        return item
    finally:
        conn.close()


def compare_scans(scan_id_a: int, scan_id_b: int) -> dict:
    a = get_history_item(scan_id_a)
    b = get_history_item(scan_id_b)
    if not a or not b:
        raise ValueError("Um ou ambos os registros selecionados não foram encontrados.")

    rep_a = a["report"]
    rep_b = b["report"]
    diffs = []

    if a["primary_ip"] != b["primary_ip"]:
        diffs.append(
            {
                "campo": "Endereço IP Principal",
                "anterior": a["primary_ip"] or "N/D",
                "atual": b["primary_ip"] or "N/D",
                "severidade": "alerta",
            }
        )
    if a["dns_hash"] != b["dns_hash"]:
        diffs.append(
            {
                "campo": "Registros DNS (Assinatura)",
                "anterior": a["dns_hash"] or "N/D",
                "atual": b["dns_hash"] or "N/D",
                "severidade": "alerta",
            }
        )
    if a["http_status"] != b["http_status"]:
        diffs.append(
            {
                "campo": "Código HTTP/HTTPS",
                "anterior": str(a["http_status"] or "N/D"),
                "atual": str(b["http_status"] or "N/D"),
                "severidade": "alerta",
            }
        )
    if a["ssl_days_remaining"] != b["ssl_days_remaining"]:
        diffs.append(
            {
                "campo": "Dias Restantes SSL/TLS",
                "anterior": str(a["ssl_days_remaining"] if a["ssl_days_remaining"] is not None else "N/D"),
                "atual": str(b["ssl_days_remaining"] if b["ssl_days_remaining"] is not None else "N/D"),
                "severidade": "info",
            }
        )

    ports_a = {p["port"] for p in rep_a.get("ports", {}).get("open_ports", [])}
    ports_b = {p["port"] for p in rep_b.get("ports", {}).get("open_ports", [])}
    if ports_a != ports_b:
        diffs.append(
            {
                "campo": "Portas TCP Abertas",
                "anterior": ", ".join(map(str, sorted(ports_a))) or "Nenhuma",
                "atual": ", ".join(map(str, sorted(ports_b))) or "Nenhuma",
                "severidade": "alerta",
            }
        )

    return {
        "scan_a": {"id": a["id"], "target": a["target"], "created_at": a["created_at"]},
        "scan_b": {"id": b["id"], "target": b["target"], "created_at": b["created_at"]},
        "differences": diffs,
        "has_changes": len(diffs) > 0,
    }


def add_monitored_target(target: str, interval_minutes: int = 60) -> dict:
    conn = get_connection()
    now = datetime.now(timezone.utc).isoformat()
    try:
        conn.execute(
            """
            INSERT INTO monitored_targets (target, enabled, interval_minutes, created_at)
            VALUES (?, 1, ?, ?)
            ON CONFLICT(target) DO UPDATE SET enabled=1, interval_minutes=excluded.interval_minutes
            """,
            (target.lower().strip(), max(5, min(1440, interval_minutes)), now),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM monitored_targets WHERE target = ?", (target.lower().strip(),)).fetchone()
        return dict(row)
    finally:
        conn.close()


def list_monitored_targets() -> list[dict]:
    conn = get_connection()
    try:
        rows = conn.execute("SELECT * FROM monitored_targets ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def toggle_monitored_target(target_id: int, enabled: bool) -> None:
    conn = get_connection()
    try:
        conn.execute("UPDATE monitored_targets SET enabled = ? WHERE id = ?", (1 if enabled else 0, target_id))
        conn.commit()
    finally:
        conn.close()


def delete_monitored_target(target_id: int) -> None:
    conn = get_connection()
    try:
        conn.execute("DELETE FROM monitored_targets WHERE id = ?", (target_id,))
        conn.commit()
    finally:
        conn.close()


def list_monitor_alerts(limit: int = 50) -> list[dict]:
    conn = get_connection()
    try:
        rows = conn.execute("SELECT * FROM monitor_alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def record_monitor_run(target: str, report: dict) -> list[dict]:
    conn = get_connection()
    now = datetime.now(timezone.utc).isoformat()
    generated_alerts = []
    try:
        row = conn.execute("SELECT * FROM monitored_targets WHERE target = ?", (target,)).fetchone()
        if not row:
            return []

        new_ip = report.get("primary_ip")
        new_dns_hash = report.get("dns", {}).get("records_hash")
        new_ssl_days = report.get("ssl", {}).get("days_remaining")
        avail = report.get("availability", {})
        new_http = avail.get("https", {}).get("status_code") or avail.get("http", {}).get("status_code")

        if row["last_checked_at"]:
            if row["last_ip"] and new_ip and row["last_ip"] != new_ip:
                generated_alerts.append(
                    ("alerta", "Mudança de IP", f"IP alterado de {row['last_ip']} para {new_ip}.")
                )
            if row["last_dns_hash"] and new_dns_hash and row["last_dns_hash"] != new_dns_hash:
                generated_alerts.append(
                    ("alerta", "Alteração de DNS", "Foram detectadas modificações nos registros DNS públicos.")
                )
            if new_http is None or (isinstance(new_http, int) and new_http >= 500):
                generated_alerts.append(
                    ("erro", "Indisponibilidade", f"Falha ou erro HTTP ({new_http or 'sem resposta'}) detectado.")
                )

        if isinstance(new_ssl_days, int) and new_ssl_days <= 15:
            sev = "erro" if new_ssl_days <= 5 else "alerta"
            generated_alerts.append(
                (sev, "Expiração SSL/TLS", f"O certificado SSL/TLS expira em {new_ssl_days} dia(s).")
            )

        for sev, cat, msg in generated_alerts:
            conn.execute(
                "INSERT INTO monitor_alerts (target, severity, category, message, created_at) VALUES (?, ?, ?, ?, ?)",
                (target, sev, cat, msg, now),
            )

        conn.execute(
            """
            UPDATE monitored_targets
            SET last_checked_at = ?, last_ip = ?, last_dns_hash = ?, last_ssl_days = ?, last_http_status = ?
            WHERE target = ?
            """,
            (now, new_ip, new_dns_hash, new_ssl_days, new_http, target),
        )
        conn.commit()
        return [{"target": target, "severity": s, "category": c, "message": m, "created_at": now} for s, c, m in generated_alerts]
    finally:
        conn.close()
