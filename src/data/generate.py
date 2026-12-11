"""Gera logs sintéticos de acesso para experimentos locais."""

import argparse
import csv
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal, TypedDict

Role = Literal["medico", "analista", "administrador", "api_servico"]
ROLES: tuple[Role, ...] = ("medico", "analista", "administrador", "api_servico")

ROLE_TABLES: dict[Role, list[str]] = {
    "medico": ["pacientes", "consultas", "prescricoes"],
    "analista": ["metricas_agregadas", "sinistros", "consultas", "logs_auditoria"],
    "administrador": [
        "contas_usuarios",
        "logs_auditoria",
        "controle_acesso",
        "pacientes",
        "prescricoes",
        "sinistros",
    ],
    "api_servico": ["consultas", "prescricoes", "sinistros"],
}

ROLE_USERS: dict[Role, list[str]] = {
    "medico": [f"medico_{number:03d}" for number in range(1, 41)],
    "analista": [f"analista_{number:03d}" for number in range(1, 21)],
    "administrador": [f"administrador_{number:03d}" for number in range(1, 9)],
    "api_servico": [f"api_{number:03d}" for number in range(1, 13)],
}

TABLES = sorted({table for tables in ROLE_TABLES.values() for table in tables})
ROLE_WEIGHTS = (48, 24, 8, 20)
EVENT_FIELDS = [
    "event_id",
    "timestamp",
    "user_id",
    "role",
    "table_name",
    "record_count",
    "ip_address",
    "operation",
    "is_export",
    "anomaly_type",
]


class Event(TypedDict):
    """Formato de um evento sintético de acesso."""

    event_id: str
    timestamp: str
    user_id: str
    role: Role
    table_name: str
    record_count: int
    ip_address: str
    operation: str
    is_export: bool
    anomaly_type: str


def _synthetic_ip(rng: random.Random) -> str:
    """Retorna um endereço de uma faixa reservada para documentação."""
    network = rng.choice(("192.0.2", "198.51.100", "203.0.113"))
    return f"{network}.{rng.randint(1, 254)}"


def _make_normal_event(index: int, n_events: int, rng: random.Random) -> Event:
    """Cria um evento normal, ou parte do período sintético de drift."""
    role = rng.choices(ROLES, weights=ROLE_WEIGHTS, k=1)[0]
    day_offset = min(index * 180 // n_events, 179)

    if role == "api_servico":
        hour = rng.randrange(24)
    elif role == "medico":
        hour = rng.randrange(6, 22)
    else:
        hour = rng.randrange(8, 19)

    timestamp = datetime(2025, 1, 1, tzinfo=timezone.utc) + timedelta(
        days=day_offset,
        hours=hour,
        minutes=rng.randrange(60),
        seconds=rng.randrange(60),
    )
    is_drift_period = index >= int(n_events * 0.8)
    is_drift_event = is_drift_period and role == "analista"

    if is_drift_event:
        # No último quinto da série, analistas passam a consultar outro
        # conjunto permitido de dados e a processar volumes maiores.
        table_name = "logs_auditoria"
        record_count = rng.randint(30, 120)
    else:
        table_name = rng.choice(ROLE_TABLES[role])
        record_count = rng.randint(1, 30)

    operation = rng.choices(
        ("read", "write", "delete"),
        weights=(94, 5, 1),
        k=1,
    )[0]

    return {
        "event_id": f"evt_{index + 1:06d}",
        "timestamp": timestamp.isoformat(),
        "user_id": rng.choice(ROLE_USERS[role]),
        "role": role,
        "table_name": table_name,
        "record_count": record_count,
        "ip_address": _synthetic_ip(rng),
        "operation": operation,
        "is_export": False,
        "anomaly_type": "behavior_drift" if is_drift_event else "",
    }


def _available_indices(events: list[Event]) -> list[int]:
    """Lista eventos ainda sem rótulo de anomalia."""
    return [
        index
        for index, event in enumerate(events)
        if not event["anomaly_type"]
    ]


def _inject_query_bursts(events: list[Event], rng: random.Random) -> None:
    """Insere rajadas curtas de consultas do mesmo usuário."""
    n_events = len(events)
    drift_start = int(n_events * 0.8)
    group_count = max(1, n_events // 500)
    slot_width = max(5, drift_start // group_count)

    for group_number in range(group_count):
        slot_start = group_number * slot_width
        slot_end = min(slot_start + slot_width - 5, drift_start - 5)
        start = rng.randint(slot_start, max(slot_start, slot_end))
        indices = range(start, start + 5)
        if any(events[index]["anomaly_type"] for index in indices):
            continue

        first_event = events[start]
        role = first_event["role"]
        user_id = first_event["user_id"]
        table_name = rng.choice(ROLE_TABLES[role])
        base_time = datetime.fromisoformat(first_event["timestamp"])

        for offset, index in enumerate(indices):
            event = events[index]
            event["timestamp"] = (base_time + timedelta(seconds=offset)).isoformat()
            event["user_id"] = user_id
            event["role"] = role
            event["table_name"] = table_name
            event["record_count"] = rng.randint(1, 20)
            event["ip_address"] = first_event["ip_address"]
            event["operation"] = "read"
            event["is_export"] = False
            event["anomaly_type"] = "query_burst"


def _inject_point_anomalies(events: list[Event], rng: random.Random) -> None:
    """Insere anomalias pontuais em eventos ainda não rotulados."""
    anomaly_rates = (
        ("off_hours", 0.01),
        ("bulk_export", 0.01),
        ("privilege_escalation", 0.005),
        ("unauthorized_table", 0.01),
    )

    for anomaly_type, rate in anomaly_rates:
        candidates = _available_indices(events)
        count = min(max(1, round(len(events) * rate)), len(candidates))
        for index in rng.sample(candidates, count):
            event = events[index]
            event["anomaly_type"] = anomaly_type

            if anomaly_type == "off_hours":
                timestamp = datetime.fromisoformat(event["timestamp"])
                event["timestamp"] = timestamp.replace(hour=rng.randrange(1, 5)).isoformat()
            elif anomaly_type == "bulk_export":
                event["record_count"] = rng.randint(500, 5000)
                event["operation"] = "export"
                event["is_export"] = True
            elif anomaly_type == "privilege_escalation":
                event["table_name"] = "controle_acesso"
                event["operation"] = "grant_privilege"
                event["record_count"] = 1
            else:
                disallowed_tables = [
                    table for table in TABLES if table not in ROLE_TABLES[event["role"]]
                ]
                event["table_name"] = rng.choice(disallowed_tables)


def generate_events(n_events: int = 50_000, seed: int = 42) -> list[Event]:
    """Gera eventos de acesso fictícios com anomalias conhecidas."""
    if n_events < 100:
        raise ValueError("n_events deve ser pelo menos 100.")

    rng = random.Random(seed)
    events = [_make_normal_event(index, n_events, rng) for index in range(n_events)]
    _inject_query_bursts(events, rng)
    _inject_point_anomalies(events, rng)
    return events


def write_events(events: list[Event], output_path: Path) -> None:
    """Grava eventos sintéticos em um arquivo CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=EVENT_FIELDS)
        writer.writeheader()
        writer.writerows(events)


def main() -> None:
    """Executa o gerador pela linha de comando."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=50_000, help="Quantidade de eventos.")
    parser.add_argument("--seed", type=int, default=42, help="Semente de aleatoriedade.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data") / "synthetic_access_logs.csv",
        help="Caminho do CSV de saída.",
    )
    args = parser.parse_args()

    events = generate_events(n_events=args.rows, seed=args.seed)
    write_events(events, args.output)
    print(f"Gerados {len(events)} eventos sintéticos em: {args.output}")


if __name__ == "__main__":
    main()
