"""Simulação diária de monitoramento, PSI e desempenho do detector."""

import math
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Mapping, Sequence

from src.agents.risk import TABLE_SENSITIVITY
from src.orchestrator import DataGuardianOrchestrator, PipelineResult

NUMERIC_FEATURES = ("record_count", "hour", "table_sensitivity")
CATEGORICAL_FEATURES = ("role", "table_name", "operation", "is_export")
DEFAULT_PSI_THRESHOLD = 0.2
DEFAULT_PERFORMANCE_DROP_THRESHOLD = 0.1


@dataclass(frozen=True)
class MonitorAlert:
    """Alerta de drift ou queda de desempenho."""

    metric: str
    value: float
    threshold: float
    message: str


@dataclass(frozen=True)
class DailyWindowReport:
    """Resumo da execução do pipeline em uma janela diária."""

    date: str
    event_count: int
    psi: dict[str, float]
    precision: float
    recall: float
    f1: float
    baseline_f1: float
    alerts: tuple[MonitorAlert, ...]


def _required_text(event: Mapping[str, object], field: str) -> str:
    """Obtém um campo textual obrigatório."""
    value = event.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"O campo {field} deve ser um texto não vazio.")
    return value


def _parse_timestamp(event: Mapping[str, object]) -> datetime:
    """Lê timestamp ISO 8601 com fuso horário."""
    value = _required_text(event, "timestamp")
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError as error:
        raise ValueError("O campo timestamp deve estar no formato ISO 8601.") from error
    if timestamp.tzinfo is None:
        raise ValueError("O campo timestamp deve incluir fuso horário.")
    return timestamp


def _parse_boolean(value: object, field: str) -> bool:
    """Converte valores booleanos comuns de dicts e CSVs."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "1", "yes"}:
            return True
        if normalized in {"false", "0", "no"}:
            return False
    raise ValueError(f"O campo {field} deve representar um valor booleano.")


def _numeric_features(event: Mapping[str, object]) -> dict[str, float]:
    """Extrai atributos numéricos sem utilizar identificadores."""
    try:
        record_count = int(event.get("record_count", ""))
    except (TypeError, ValueError) as error:
        raise ValueError("O campo record_count deve ser um inteiro.") from error
    if record_count < 0:
        raise ValueError("O campo record_count não pode ser negativo.")

    table_name = _required_text(event, "table_name")
    return {
        "record_count": float(record_count),
        "hour": float(_parse_timestamp(event).hour),
        "table_sensitivity": float(TABLE_SENSITIVITY.get(table_name, 2)),
    }


def _categorical_features(event: Mapping[str, object]) -> dict[str, str]:
    """Extrai atributos categóricos sem utilizar identificadores."""
    return {
        "role": _required_text(event, "role"),
        "table_name": _required_text(event, "table_name"),
        "operation": _required_text(event, "operation"),
        "is_export": str(_parse_boolean(event.get("is_export"), "is_export")).lower(),
    }


def _numeric_bin_counts(values: Sequence[float], edges: Sequence[float]) -> list[int]:
    """Conta valores em bins definidos pela amostra de referência."""
    counts = [0] * (len(edges) + 1)
    for value in values:
        counts[bisect_right(edges, value)] += 1
    return counts


def _quantile_edges(values: Sequence[float], bins: int) -> list[float]:
    """Calcula limites únicos de bins por quantis da referência."""
    ordered = sorted(values)
    edges: list[float] = []
    for bin_index in range(1, bins):
        value_index = min(len(ordered) - 1, bin_index * len(ordered) // bins)
        edge = ordered[value_index]
        if ordered[0] < edge < ordered[-1] and (not edges or edge > edges[-1]):
            edges.append(edge)
    return edges


def _psi_from_counts(
    expected_counts: Sequence[int],
    actual_counts: Sequence[int],
    epsilon: float = 1e-6,
) -> float:
    """Calcula PSI com suavização para bins vazios."""
    bin_count = len(expected_counts)
    expected_total = sum(expected_counts) + epsilon * bin_count
    actual_total = sum(actual_counts) + epsilon * bin_count
    psi = 0.0
    for expected, actual in zip(expected_counts, actual_counts):
        expected_share = (expected + epsilon) / expected_total
        actual_share = (actual + epsilon) / actual_total
        psi += (actual_share - expected_share) * math.log(
            actual_share / expected_share
        )
    return psi


def population_stability_index(
    reference: Sequence[float],
    current: Sequence[float],
    *,
    bins: int = 10,
) -> float:
    """Calcula PSI numérico usando quantis da referência como limites."""
    if not reference or not current:
        raise ValueError("As distribuições de referência e atual não podem ser vazias.")
    if bins < 2:
        raise ValueError("bins deve ser pelo menos 2.")
    if any(not math.isfinite(value) for value in (*reference, *current)):
        raise ValueError("Os valores do PSI devem ser finitos.")

    edges = _quantile_edges(reference, bins)
    expected_counts = _numeric_bin_counts(reference, edges)
    actual_counts = _numeric_bin_counts(current, edges)
    return _psi_from_counts(expected_counts, actual_counts)


def _categorical_psi(reference: Sequence[str], current: Sequence[str]) -> float:
    """Calcula PSI para uma variável categórica."""
    if not reference or not current:
        raise ValueError("As distribuições de referência e atual não podem ser vazias.")

    categories = sorted(set(reference) | set(current))
    expected_counts = [reference.count(category) for category in categories]
    actual_counts = [current.count(category) for category in categories]
    return _psi_from_counts(expected_counts, actual_counts)


def _performance_metrics(
    events: Sequence[Mapping[str, object]],
    results: Sequence[PipelineResult],
) -> tuple[float, float, float]:
    """Calcula precision, recall e F1 da detecção contra rótulos sintéticos."""
    if len(events) != len(results):
        raise ValueError("Cada evento deve ter um resultado do pipeline.")

    true_positive = false_positive = false_negative = 0
    for event, result in zip(events, results):
        anomaly_type = event.get("anomaly_type")
        if not isinstance(anomaly_type, str):
            raise ValueError("O campo anomaly_type é necessário para avaliar desempenho.")
        actual = bool(anomaly_type)
        predicted = result.detection.is_anomaly
        if actual and predicted:
            true_positive += 1
        elif predicted:
            false_positive += 1
        elif actual:
            false_negative += 1

    precision = (
        true_positive / (true_positive + false_positive)
        if true_positive + false_positive
        else 0.0
    )
    recall = (
        true_positive / (true_positive + false_negative)
        if true_positive + false_negative
        else 0.0
    )
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0.0
    )
    return precision, recall, f1


def _psi_for_window(
    reference_events: Sequence[Mapping[str, object]],
    current_events: Sequence[Mapping[str, object]],
    bins: int,
) -> dict[str, float]:
    """Compara as features principais da referência e da janela diária."""
    reference_numeric = [
        _numeric_features(event) for event in reference_events
    ]
    current_numeric = [_numeric_features(event) for event in current_events]
    reference_categorical = [
        _categorical_features(event) for event in reference_events
    ]
    current_categorical = [
        _categorical_features(event) for event in current_events
    ]
    psi_values: dict[str, float] = {}

    for feature in NUMERIC_FEATURES:
        psi_values[feature] = population_stability_index(
            [row[feature] for row in reference_numeric],
            [row[feature] for row in current_numeric],
            bins=bins,
        )
    for feature in CATEGORICAL_FEATURES:
        psi_values[feature] = _categorical_psi(
            [row[feature] for row in reference_categorical],
            [row[feature] for row in current_categorical],
        )
    return psi_values


def monitor_daily_batches(
    orchestrator: DataGuardianOrchestrator,
    reference_events: Sequence[Mapping[str, object]],
    events: Sequence[Mapping[str, object]],
    *,
    psi_threshold: float = DEFAULT_PSI_THRESHOLD,
    performance_drop_threshold: float = DEFAULT_PERFORMANCE_DROP_THRESHOLD,
    bins: int = 10,
) -> list[DailyWindowReport]:
    """Executa o pipeline em lotes diários e sinaliza PSI ou queda de F1."""
    if not reference_events:
        raise ValueError("A janela de referência não pode estar vazia.")
    if not events:
        return []
    if psi_threshold <= 0 or performance_drop_threshold < 0:
        raise ValueError("Os limiares devem ser positivos ou zero para queda de F1.")
    if bins < 2:
        raise ValueError("bins deve ser pelo menos 2.")

    baseline_results = orchestrator.run(reference_events)
    _, _, baseline_f1 = _performance_metrics(reference_events, baseline_results)
    grouped_events: dict[str, list[Mapping[str, object]]] = defaultdict(list)
    for event in events:
        day = _parse_timestamp(event).date().isoformat()
        grouped_events[day].append(event)

    reports: list[DailyWindowReport] = []
    for day in sorted(grouped_events):
        daily_events = grouped_events[day]
        results = orchestrator.run(daily_events)
        precision, recall, f1 = _performance_metrics(daily_events, results)
        psi_values = _psi_for_window(reference_events, daily_events, bins)
        alerts = [
            MonitorAlert(
                metric=f"psi_{feature}",
                value=value,
                threshold=psi_threshold,
                message=f"PSI de {feature} excedeu o limiar configurado.",
            )
            for feature, value in psi_values.items()
            if value >= psi_threshold
        ]
        performance_drop = baseline_f1 - f1
        if performance_drop > performance_drop_threshold:
            alerts.append(
                MonitorAlert(
                    metric="f1_drop",
                    value=performance_drop,
                    threshold=performance_drop_threshold,
                    message="F1 diário caiu além do limiar frente à referência.",
                )
            )

        reports.append(
            DailyWindowReport(
                date=day,
                event_count=len(daily_events),
                psi=psi_values,
                precision=precision,
                recall=recall,
                f1=f1,
                baseline_f1=baseline_f1,
                alerts=tuple(alerts),
            )
        )

    return reports
