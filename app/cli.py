import argparse
import asyncio
import json
import sys
from pathlib import Path

from app.core.database import init_db
from app.core.security import ValidationError
from app.services.orchestrator import execute_full_diagnostic
from app.services.report_exporter import export_csv_bytes, export_json_bytes, export_pdf_bytes
from app.services.sanitizer import sanitize_report_for_sharing


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="Diagnóstico Web 3.0 CLI — Auditoria não invasiva de domínios, DNS, SSL/TLS, E-mail e Rede.",
    )
    parser.add_argument("target", help="Domínio, URL ou IP público alvo (ex.: exemplo.com.br)")
    parser.add_argument("--ports", action="store_true", help="Incluir varredura de portas TCP comuns")
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Declaração explícita de autorização do proprietário (obrigatória ao usar --ports)",
    )
    parser.add_argument(
        "--format",
        choices=["summary", "json", "csv", "pdf"],
        default="summary",
        help="Formato de saída (padrão: summary)",
    )
    parser.add_argument("--output", "-o", help="Caminho do arquivo de saída (ex.: relatorio.pdf ou saida.json)")
    parser.add_argument(
        "--sanitize",
        action="store_true",
        help="Mascarar IPs, blocos CIDR e seriais no relatório exportado para compartilhamento seguro",
    )
    parser.add_argument("--no-save", action="store_true", help="Não salvar o resultado no banco SQLite local")
    return parser


async def _run_cli(args: argparse.Namespace) -> int:
    if args.ports and not args.authorized:
        print("[ERRO] Para executar varredura de portas (--ports), informe também --authorized.", file=sys.stderr)
        return 2

    if not args.no_save:
        init_db()

    try:
        report = await execute_full_diagnostic(
            raw_target=args.target,
            scan_ports=args.ports,
            port_mode="common",
            owner_authorized=args.authorized,
            save_to_history=not args.no_save,
        )
    except ValidationError as exc:
        print(f"[BLOQUEADO] {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[ERRO] {exc}", file=sys.stderr)
        return 1

    if args.sanitize:
        report = sanitize_report_for_sharing(report)

    if args.format == "summary":
        ps = report.get("posture_score", {})
        print("=" * 72)
        print(f"DIAGNÓSTICO WEB 3.0 — {report.get('target')}")
        print("=" * 72)
        print(f"Status Geral   : {report.get('overall_status')}")
        print(f"Score Postura  : {ps.get('total_score', 'N/D')}/100 (Conceito {ps.get('grade', '-')}) — {ps.get('classification', '')}")
        print(f"IP Principal   : {report.get('primary_ip') or 'Não resolvido'}")
        ssl_d = report.get("ssl", {})
        print(f"SSL/TLS        : {'Válido' if ssl_d.get('valid') else 'Inválido/Ausente'} ({ssl_d.get('days_remaining', 'N/D')} dias restantes)")
        email_s = report.get("email_security", {})
        if email_s.get("applicable"):
            spf = email_s.get("spf", {})
            dmarc = email_s.get("dmarc", {})
            print(f"E-mail Auth    : SPF={spf.get('all_policy', 'Ausente')} ({spf.get('dns_lookups', 0)}/10 lookups) | DMARC p={dmarc.get('policy', 'ausente')}")
        ct = report.get("ct_logs", {})
        if ct.get("applicable") and not ct.get("error"):
            print(f"CT Logs        : {ct.get('unique_subdomains_count', 0)} subdomínios únicos encontrados em crt.sh")
        print("=" * 72)

    if args.output:
        out_path = Path(args.output)
        if args.format == "pdf":
            out_path.write_bytes(export_pdf_bytes(report))
        elif args.format == "csv":
            out_path.write_bytes(export_csv_bytes(report))
        else:
            out_path.write_bytes(export_json_bytes(report))
        print(f"[OK] Relatório salvo em: {out_path.resolve()}")
    elif args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    elif args.format == "csv":
        print(export_csv_bytes(report).decode("utf-8-sig"))

    return 0


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args()
    raise SystemExit(asyncio.run(_run_cli(args)))


if __name__ == "__main__":
    main()
