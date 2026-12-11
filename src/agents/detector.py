"""Detecção de anomalias por Isolation Forest, z-score e regras."""

import math
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Mapping, Sequence

from sklearn.ensemble import IsolationForest

from src.data.generate import ROLE_TABLES, Role


@dataclass(frozen=True)
class DetectionResult:
    """Resultado da detecção para um evento."""

    event_id: str
    is_anomaly: bool
    iforest_anomaly: bool
    baseline_anomaly: bool
    anomaly_score: float
    z_score: float
    rule_labels: tuple[str, ...]


@dataclass(frozen=True)
class _ParsedEvent:
    """Campos necessários para regras e extração de features."""

    event_id: str
    timestamp: datetime
    user_id: str
    role: Role
    table_name: str
    record_count: int
    operation: str
    is_export: bool


def _required_text(event: Mapping[str, object], field: str) -> str:
    """Obtém um campo textual obrigatório."""
    value = event.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"O campo {field} deve ser um texto não vazio.")
    return value


def _validate_pseudonym(value: str, field: str) -> None:
    """Requires the lowercase hexadecimal format emitted by the HMAC step."""
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise ValueError(f"{field} deve ser pseudonimizado antes da detecção.")


def _parse_bool(value: object, field: str) -> bool:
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


def _parse_event(event: Mapping[str, object]) -> _ParsedEvent:
    """Valida e converte os campos de um evento."""
    event_id = _required_text(event, "event_id")
    user_id = _required_text(event, "user_id")
    _validate_pseudonym(user_id, "user_id")
    _validate_pseudonym(_required_text(event, "ip_address"), "ip_address")
    role_value = _required_text(event, "role")
    if role_value not in ROLE_TABLES:
        raise ValueError(f"Valor de role não reconhecido: {role_value}.")

    timestamp_value = _required_text(event, "timestamp")
    try:
        timestamp = datetime.fromisoformat(timestamp_value)
    except ValueError as error:
        raise ValueError("O campo timestamp deve estar no formato ISO 8601.") from error
    if timestamp.tzinfo is None:
        raise ValueError("O campo timestamp deve incluir fuso horário.")

    try:
        record_count = int(event.get("record_count", ""))
    except (TypeError, ValueError) as error:
        raise ValueError("O campo record_count deve ser um inteiro.") from error
    if record_count < 0:
        raise ValueError("O campo record_count não pode ser negativo.")

    return _ParsedEvent(
        event_id=event_id,
        timestamp=timestamp,
        user_id=user_id,
        role=role_value,
        table_name=_required_text(event, "table_name"),
        record_count=record_count,
        operation=_required_text(event, "operation"),
        is_export=_parse_bool(event.get("is_export"), "is_export"),
    )


def _feature_vector(event: _ParsedEvent) -> list[float]:
    """Codifica apenas atributos comportamentais, nunca identificadores."""
    hour_angle = 2 * math.pi * event.timestamp.hour / 24
    operation = event.operation.lower()
    sensitive_tables = {
        "pacientes",
        "prescricoes",
        "contas_usuarios",
        "controle_acesso",
    }

    return [
        math.log1p(event.record_count),
        math.sin(hour_angle),
        math.cos(hour_angle),
        float(event.is_export),
        float(operation == "write"),
        float(operation in {"delete", "grant_privilege"}),
        float(event.table_name in sensitive_tables),
        float(event.table_name not in ROLE_TABLES[event.role]),
        float(event.role == "api_servico"),
    ]


def _query_burst_indices(
    events: Sequence[_ParsedEvent],
    window_seconds: int,
    min_events: int,
) -> set[int]:
    """Identifica eventos em janelas densas por usuário pseudonimizado."""
    by_user: dict[str, list[tuple[datetime, int]]] = {}
    for index, event in enumerate(events):
        by_user.setdefault(event.user_id, []).append((event.timestamp, index))

    burst_indices: set[int] = set()
    window = timedelta(seconds=window_seconds)
    for user_events in by_user.values():
        user_events.sort(key=lambda item: item[0])
        left = 0
        marked_through = -1
        for right, (timestamp, _) in enumerate(user_events):
            while timestamp - user_events[left][0] > window:
                left += 1
            if right - left + 1 >= min_events:
                for position in range(max(left, marked_through + 1), right + 1):
                    burst_indices.add(user_events[position][1])
                marked_through = max(marked_through, right)

    return burst_indices


class DetectorAgent:
    """Combina Isolation Forest, z-score e regras de acesso."""

    def __init__(
        self,
        *,
        contamination: float = 0.05,
        z_threshold: float = 3.0,
        random_state: int = 42,
        burst_window_seconds: int = 300,
        burst_min_events: int = 5,
    ) -> None:
        """Configura o detector e os limiares determinísticos."""
        if not 0 < contamination < 0.5:
            raise ValueError("contamination deve estar entre 0 e 0.5.")
        if z_threshold <= 0:
            raise ValueError("z_threshold deve ser positivo.")
        if burst_window_seconds <= 0 or burst_min_events < 2:
            raise ValueError("A janela deve ser positiva e a rajada ter ao menos 2 eventos.")

        self._model = IsolationForest(
            contamination=contamination,
            random_state=random_state,
            n_estimators=100,
        )
        self._z_threshold = z_threshold
        self._burst_window_seconds = burst_window_seconds
        self._burst_min_events = burst_min_events
        self._record_mean = 0.0
        self._record_std = 1.0
        self._is_fitted = False

    def fit(self, reference_events: Sequence[Mapping[str, object]]) -> None:
        """Ajusta o modelo em eventos de referência já pseudonimizados."""
        if len(reference_events) < 2:
            raise ValueError("São necessários pelo menos dois eventos para treinar.")

        parsed_events = [_parse_event(event) for event in reference_events]
        record_counts = [event.record_count for event in parsed_events]
        self._record_mean = sum(record_counts) / len(record_counts)
        variance = sum(
            (count - self._record_mean) ** 2 for count in record_counts
        ) / len(record_counts)
        self._record_std = math.sqrt(variance) or 1.0
        self._model.fit([_feature_vector(event) for event in parsed_events])
        self._is_fitted = True

    def detect(
        self,
        events: Sequence[Mapping[str, object]],
    ) -> list[DetectionResult]:
        """Retorna decisões para eventos com usuário e IP pseudonimizados."""
        if not self._is_fitted:
            raise RuntimeError("Chame fit() com eventos de referência antes de detect().")
        if not events:
            return []

        parsed_events = [_parse_event(event) for event in events]
        features = [_feature_vector(event) for event in parsed_events]
        predictions = self._model.predict(features)
        anomaly_scores = -self._model.score_samples(features)
        burst_indices = _query_burst_indices(
            parsed_events,
            self._burst_window_seconds,
            self._burst_min_events,
        )

        results: list[DetectionResult] = []
        for index, event in enumerate(parsed_events):
            z_score = abs(event.record_count - self._record_mean) / self._record_std
            baseline_anomaly = z_score >= self._z_threshold
            rule_labels: list[str] = []

            if event.role != "api_servico":
                start_hour, end_hour = (
                    (6, 22) if event.role == "medico" else (8, 19)
                )
                if not start_hour <= event.timestamp.hour < end_hour:
                    rule_labels.append("off_hours")
            if event.is_export and event.record_count >= 100:
                rule_labels.append("bulk_export")
            if event.operation in {"grant_privilege", "permission_change"} and (
                event.role != "administrador"
            ):
                rule_labels.append("privilege_escalation")
            if event.table_name not in ROLE_TABLES[event.role]:
                rule_labels.append("unauthorized_table")
            if (
                event.role == "analista"
                and event.table_name == "logs_auditoria"
                and event.record_count >= 30
            ):
                rule_labels.append("behavior_drift")
            if index in burst_indices:
                rule_labels.append("query_burst")

            iforest_anomaly = predictions[index] == -1
            is_anomaly = iforest_anomaly or baseline_anomaly or bool(rule_labels)
            results.append(
                DetectionResult(
                    event_id=event.event_id,
                    is_anomaly=is_anomaly,
                    iforest_anomaly=iforest_anomaly,
                    baseline_anomaly=baseline_anomaly,
                    anomaly_score=float(anomaly_scores[index]),
                    z_score=z_score,
                    rule_labels=tuple(rule_labels),
                )
            )

        return results
