#!/usr/bin/env python3
"""Analisador defensivo de logs de autenticação de laboratório.

Detecta dois padrões clássicos em registros sintéticos (ou exportados de um
ambiente de laboratório próprio):
1. Força bruta (brute force): muitas falhas seguidas no mesmo serviço/usuário.
2. Password spraying: tentativas distribuídas em vários usuários a partir do mesmo IP.

Uso:
    python scripts/analisar_logs_defesa.py
    python scripts/analisar_logs_defesa.py scripts/sample_logs/auth_lab_sample.log
"""

from __future__ import annotations

import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

LOG_PATTERN = re.compile(
    r"^(?P<ts>\S+)\s+service=(?P<service>\S+)\s+src_ip=(?P<src_ip>\S+)\s+"
    r"user=(?P<user>\S+)\s+status=(?P<status>FAIL|SUCCESS)$"
)

BRUTE_FORCE_THRESHOLD = 4
SPRAY_USERS_THRESHOLD = 4


@dataclass(frozen=True)
class AuthEvent:
    ts: str
    service: str
    src_ip: str
    user: str
    status: str


def parse_log(path: Path) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = LOG_PATTERN.match(line)
        if match:
            events.append(AuthEvent(**match.groupdict()))
    return events


def analyze_events(events: list[AuthEvent]) -> dict[str, list[str]]:
    brute_force_counts: dict[tuple[str, str, str], int] = defaultdict(int)
    brute_force_success: set[tuple[str, str, str]] = set()
    spray_users: dict[tuple[str, str], set[str]] = defaultdict(set)
    spray_fails: dict[tuple[str, str], int] = defaultdict(int)

    for ev in events:
        bf_key = (ev.service, ev.src_ip, ev.user)
        sp_key = (ev.service, ev.src_ip)
        if ev.status == "FAIL":
            brute_force_counts[bf_key] += 1
            spray_users[sp_key].add(ev.user)
            spray_fails[sp_key] += 1
        elif brute_force_counts[bf_key] >= BRUTE_FORCE_THRESHOLD:
            brute_force_success.add(bf_key)

    findings: dict[str, list[str]] = {
        "brute_force": [],
        "password_spraying": [],
        "compromise_indicators": [],
    }

    for key, count in sorted(brute_force_counts.items()):
        service, src_ip, user = key
        if count >= BRUTE_FORCE_THRESHOLD:
            findings["brute_force"].append(
                f"[{service}] IP {src_ip} -> usuário '{user}': {count} falhas consecutivas/acumuladas."
            )
            if key in brute_force_success:
                findings["compromise_indicators"].append(
                    f"[{service}] ALERTA CRÍTICO: IP {src_ip} obteve SUCCESS para '{user}' após {count} falhas."
                )

    for (service, src_ip), users in sorted(spray_users.items()):
        if len(users) >= SPRAY_USERS_THRESHOLD:
            total_fails = spray_fails[(service, src_ip)]
            users_preview = ", ".join(sorted(users))
            findings["password_spraying"].append(
                f"[{service}] IP {src_ip} -> {len(users)} usuários distintos ({users_preview}), {total_fails} falhas."
            )

    return findings


def print_report(log_path: Path, events: list[AuthEvent], findings: dict[str, list[str]]) -> None:
    try:
        display_path = log_path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        display_path = str(log_path)

    print("=" * 68)
    print("RELATÓRIO DEFENSIVO DE ANÁLISE DE LOGS (LABORATÓRIO)")
    print("=" * 68)
    print(f"Arquivo analisado : {display_path}")
    print(f"Eventos válidos   : {len(events)}")
    print("-" * 68)

    print("\n1) Possível Força Bruta (limiar >= " f"{BRUTE_FORCE_THRESHOLD} falhas no mesmo usuário):")
    if findings["brute_force"]:
        for item in findings["brute_force"]:
            print(f"   - {item}")
    else:
        print("   - Nenhum padrão detectado.")

    print("\n2) Possível Password Spraying (limiar >= " f"{SPRAY_USERS_THRESHOLD} usuários distintos):")
    if findings["password_spraying"]:
        for item in findings["password_spraying"]:
            print(f"   - {item}")
    else:
        print("   - Nenhum padrão detectado.")

    print("\n3) Indicadores de Comprometimento Pós-Falha:")
    if findings["compromise_indicators"]:
        for item in findings["compromise_indicators"]:
            print(f"   - {item}")
    else:
        print("   - Nenhum login bem-sucedido após rajada de falhas.")

    print("\n4) Recomendações Imediatas:")
    print("   - Aplicar rate limiting / Fail2Ban nos serviços expostos.")
    print("   - Desabilitar protocolos legados (FTP em texto claro, SMBv1).")
    print("   - Exigir senhas fortes e autenticação multifator (MFA).")
    print("   - Redefinir credenciais de contas com indicador de comprometimento.")
    print("=" * 68)


def main() -> int:
    default_log = Path(__file__).parent / "sample_logs" / "auth_lab_sample.log"
    log_path = Path(sys.argv[1]) if len(sys.argv) > 1 else default_log

    if not log_path.exists():
        print(f"Erro: arquivo não encontrado: {log_path}", file=sys.stderr)
        return 1

    events = parse_log(log_path)
    findings = analyze_events(events)
    print_report(log_path, events, findings)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
