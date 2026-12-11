"""Classificação calibrada de risco para eventos de acesso."""

import math
from collections import Counter
from dataclasses import dataclass
from typing import Literal, Mapping, Sequence

import shap
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier

from src.agents.detector import DetectionResult
from src.data.generate import ROLE_TABLES, Role

RiskLevel = Literal["baixo", "medio", "alto", "critico"]
RISK_LEVELS: tuple[RiskLevel, ...] = ("baixo", "medio", "alto", "critico")
ANOMALY_RISK: dict[str, RiskLevel] = {
    "": "baixo",
    "off_hours": "medio",
    "behavior_drift": "medio",
    "bulk_export": "alto",
    "unauthorized_table": "alto",
    "query_burst": "alto",
    "privilege_escalation": "critico",
}
TABLE_SENSITIVITY = {
    "metricas_agregadas": 1,
    "consultas": 2,
    "sinistros": 2,
    "logs_auditoria": 2,
    "pacientes": 3,
    "prescricoes": 3,
    "contas_usuarios": 3,
    "controle_acesso": 3,
}
ROLE_FEATURES: tuple[Role, ...] = (
    "medico",
    "analista",
    "administrador",
    "api_servico",
)
RULE_FEATURES = (
    "off_hours",
    "bulk_export",
    "privilege_escalation",
    "unauthorized_table",
    "query_burst",
    "behavior_drift",
)
FEATURE_NAMES = (
    "log_record_count",
    "table_sensitivity",
    "unknown_table",
    "detector_anomaly_score",
    "detector_z_score",
    "detector_is_anomaly",
    "iforest_anomaly",
    "baseline_anomaly",
    "is_export",
    "operation_write",
    "operation_delete",
    "operation_export",
    "operation_grant_privilege",
    *(f"role_{role}" for role in ROLE_FEATURES),
    *(f"rule_{rule}" for rule in RULE_FEATURES),
)


@dataclass(frozen=True)
class RiskAssessment:
    """Risco previsto e probabilidades calibradas para um evento."""

    event_id: str
    risk_level: RiskLevel
    confidence: float
    probabilities: dict[RiskLevel, float]


@dataclass(frozen=True)
class FeatureContribution:
    """Contribuição SHAP de uma feature para o risco previsto."""

    feature: str
    value: float
    contribution: float


def _required_text(event: Mapping[str, object], field: str) -> str:
    """Obtém um campo textual obrigatório."""
    value = event.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"O campo {field} deve ser um texto não vazio.")
    return value


def _is_pseudonym(value: str) -> bool:
    """Verifica o formato hexadecimal de saída do pseudonimizador HMAC."""
    return len(value) == 64 and all(
        character in "0123456789abcdef" for character in value
    )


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


def _feature_vector(
    event: Mapping[str, object],
    detection: DetectionResult,
) -> list[float]:
    """Cria features sem usar identificadores ou o rótulo de treinamento."""
    user_id = _required_text(event, "user_id")
    ip_address = _required_text(event, "ip_address")
    if not _is_pseudonym(user_id) or not _is_pseudonym(ip_address):
        raise ValueError("user_id e ip_address devem ser pseudonimizados antes do risco.")

    event_id = _required_text(event, "event_id")
    if event_id != detection.event_id:
        raise ValueError("O resultado do detector não corresponde ao evento.")

    role_value = _required_text(event, "role")
    if role_value not in ROLE_TABLES:
        raise ValueError(f"Valor de role não reconhecido: {role_value}.")
    role = role_value
    table_name = _required_text(event, "table_name")
    operation = _required_text(event, "operation").lower()

    try:
        record_count = int(event.get("record_count", ""))
    except (TypeError, ValueError) as error:
        raise ValueError("O campo record_count deve ser um inteiro.") from error
    if record_count < 0:
        raise ValueError("O campo record_count não pode ser negativo.")
    if not math.isfinite(detection.anomaly_score) or not math.isfinite(detection.z_score):
        raise ValueError("Os scores do detector devem ser valores finitos.")

    table_sensitivity = TABLE_SENSITIVITY.get(table_name, 2)
    features = [
        math.log1p(record_count),
        float(table_sensitivity),
        float(table_name not in TABLE_SENSITIVITY),
        detection.anomaly_score,
        detection.z_score,
        float(detection.is_anomaly),
        float(detection.iforest_anomaly),
        float(detection.baseline_anomaly),
        float(_parse_bool(event.get("is_export"), "is_export")),
        float(operation == "write"),
        float(operation == "delete"),
        float(operation == "export"),
        float(operation in {"grant_privilege", "permission_change"}),
    ]
    features.extend(float(role == known_role) for known_role in ROLE_FEATURES)
    features.extend(
        float(rule in detection.rule_labels) for rule in RULE_FEATURES
    )
    return features


def _risk_label(event: Mapping[str, object]) -> RiskLevel:
    """Mapeia o rótulo sintético de anomalia para uma classe de risco."""
    anomaly_type = event.get("anomaly_type")
    if not isinstance(anomaly_type, str) or anomaly_type not in ANOMALY_RISK:
        raise ValueError("O evento de treinamento possui anomaly_type desconhecido.")
    return ANOMALY_RISK[anomaly_type]


def _new_forest(random_state: int) -> RandomForestClassifier:
    """Cria uma floresta balanceada para as classes de risco."""
    return RandomForestClassifier(
        n_estimators=100,
        class_weight="balanced_subsample",
        random_state=random_state,
    )


class RiskAgent:
    """Classifica risco com Random Forest calibrada e explicações SHAP."""

    def __init__(self, *, random_state: int = 42) -> None:
        """Inicializa o agente ainda não treinado."""
        self._random_state = random_state
        self._model: CalibratedClassifierCV | None = None
        self._explanation_model: RandomForestClassifier | None = None
        self._explainer: shap.TreeExplainer | None = None

    def fit(
        self,
        events: Sequence[Mapping[str, object]],
        detections: Sequence[DetectionResult],
    ) -> None:
        """Treina e calibra o classificador com eventos pseudonimizados."""
        if len(events) != len(detections):
            raise ValueError("Cada evento deve ter exatamente um resultado do detector.")
        if len(events) < 2:
            raise ValueError("São necessários pelo menos dois eventos para treinar.")

        features = [
            _feature_vector(event, detection)
            for event, detection in zip(events, detections)
        ]
        labels = [_risk_label(event) for event in events]
        counts = Counter(labels)
        if len(counts) != len(RISK_LEVELS):
            raise ValueError("O treinamento deve conter as quatro classes de risco.")
        min_class_count = min(counts.values())
        if min_class_count < 2:
            raise ValueError("Cada classe precisa de ao menos dois exemplos para calibração.")

        cv_folds = min(3, min_class_count)
        self._model = CalibratedClassifierCV(
            estimator=_new_forest(self._random_state),
            method="sigmoid",
            cv=cv_folds,
        )
        self._model.fit(features, labels)

        self._explanation_model = _new_forest(self._random_state)
        self._explanation_model.fit(features, labels)
        self._explainer = shap.TreeExplainer(self._explanation_model)

    def predict(
        self,
        events: Sequence[Mapping[str, object]],
        detections: Sequence[DetectionResult],
    ) -> list[RiskAssessment]:
        """Retorna risco previsto e probabilidades calibradas por evento."""
        if self._model is None:
            raise RuntimeError("Chame fit() antes de predict().")
        if len(events) != len(detections):
            raise ValueError("Cada evento deve ter exatamente um resultado do detector.")
        if not events:
            return []

        features = [
            _feature_vector(event, detection)
            for event, detection in zip(events, detections)
        ]
        predicted_levels = self._model.predict(features)
        predicted_probabilities = self._model.predict_proba(features)
        classes = self._model.classes_

        assessments: list[RiskAssessment] = []
        for index, predicted_level in enumerate(predicted_levels):
            if predicted_level not in RISK_LEVELS:
                raise RuntimeError("O classificador retornou uma classe desconhecida.")
            risk_level = predicted_level
            probabilities = {
                class_name: float(predicted_probabilities[index][class_index])
                for class_index, class_name in enumerate(classes)
            }
            confidence = probabilities[risk_level]
            assessments.append(
                RiskAssessment(
                    event_id=_required_text(events[index], "event_id"),
                    risk_level=risk_level,
                    confidence=confidence,
                    probabilities=probabilities,
                )
            )
        return assessments

    def explain(
        self,
        event: Mapping[str, object],
        detection: DetectionResult,
        *,
        top_k: int = 5,
    ) -> list[FeatureContribution]:
        """Explica com SHAP a classe prevista para um evento."""
        if self._explainer is None or self._explanation_model is None:
            raise RuntimeError("Chame fit() antes de explain().")
        if not 1 <= top_k <= len(FEATURE_NAMES):
            raise ValueError(f"top_k deve estar entre 1 e {len(FEATURE_NAMES)}.")

        assessment = self.predict([event], [detection])[0]
        class_index = list(self._explanation_model.classes_).index(
            assessment.risk_level
        )
        raw_values = self._explainer.shap_values(
            np.asarray([_feature_vector(event, detection)], dtype=float)
        )
        if isinstance(raw_values, list):
            class_values = raw_values[class_index][0]
        elif len(raw_values.shape) == 3:
            if raw_values.shape[0] == 1:
                class_values = raw_values[0, :, class_index]
            elif raw_values.shape[1] == 1:
                class_values = raw_values[class_index, 0, :]
            else:
                raise RuntimeError("Formato de valores SHAP não reconhecido.")
        elif len(raw_values.shape) == 2:
            class_values = raw_values[0]
        else:
            raise RuntimeError("Formato de valores SHAP não reconhecido.")

        vector = _feature_vector(event, detection)
        contributions = [
            FeatureContribution(
                feature=FEATURE_NAMES[index],
                value=vector[index],
                contribution=float(class_values[index]),
            )
            for index in range(len(FEATURE_NAMES))
        ]
        contributions.sort(key=lambda item: abs(item.contribution), reverse=True)
        return contributions[:top_k]
