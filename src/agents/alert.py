"""Geração de alertas segmentados por público."""

import math
from dataclasses import dataclass
from typing import Literal, Mapping

from src.agents.detector import DetectionResult
from src.agents.risk import RiskAssessment, RiskLevel

Audience = Literal["security_team", "data_protection_officer", "manager"]
Priority = Literal["baixa", "media", "alta", "urgente"]

AUDIENCE_LABELS: dict[Audience, str] = {
    "security_team": "Equipe de segurança",
    "data_protection_officer": "Encarregado de proteção de dados",
    "manager": "Gestão",
}
PRIORITIES: dict[Audience, dict[RiskLevel, Priority]] = {
    "security_team": {
        "baixo": "baixa",
        "medio": "media",
        "alto": "alta",
        "critico": "urgente",
    },
    "data_protection_officer": {
        "baixo": "baixa",
        "medio": "media",
        "alto": "alta",
        "critico": "urgente",
    },
    "manager": {
        "baixo": "baixa",
        "medio": "media",
        "alto": "alta",
        "critico": "alta",
    },
}
RULE_DESCRIPTIONS = {
    "off_hours": "acesso fora do horário esperado",
    "bulk_export": "exportação de grande volume",
    "privilege_escalation": "tentativa de alteração de privilégio",
    "unauthorized_table": "tabela fora do escopo usual do papel",
    "query_burst": "rajada de consultas",
    "behavior_drift": "mudança de padrão de acesso",
}


@dataclass(frozen=True)
class Alert:
    """Alerta destinado a um público específico."""

    event_id: str
    audience: Audience
    audience_label: str
    priority: Priority
    risk_level: RiskLevel
    confidence: float
    title: str
    message: str


def _required_text(event: Mapping[str, object], field: str) -> str:
    """Obtém um campo textual obrigatório."""
    value = event.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"O campo {field} deve ser um texto não vazio.")
    return value


def _signals(rule_labels: tuple[str, ...]) -> str:
    """Converte códigos conhecidos em descrições legíveis."""
    descriptions = [
        RULE_DESCRIPTIONS[label]
        for label in rule_labels
        if label in RULE_DESCRIPTIONS
    ]
    return "; ".join(descriptions) if descriptions else "desvio estatístico detectado"


class AlertAgent:
    """Cria alertas sem incluir identificadores de usuário ou IP."""

    def create_alerts(
        self,
        event: Mapping[str, object],
        detection: DetectionResult,
        assessment: RiskAssessment,
    ) -> list[Alert]:
        """Gera alertas segmentados para eventos que exigem atenção."""
        event_id = _required_text(event, "event_id")
        if event_id != detection.event_id or event_id != assessment.event_id:
            raise ValueError("Os resultados recebidos não correspondem ao evento.")
        if not math.isfinite(assessment.confidence) or not 0 <= assessment.confidence <= 1:
            raise ValueError("A confiança deve estar entre 0 e 1.")
        if assessment.risk_level not in PRIORITIES["security_team"]:
            raise ValueError("Nível de risco não reconhecido.")
        if not detection.is_anomaly and assessment.risk_level == "baixo":
            return []

        role = _required_text(event, "role")
        table_name = _required_text(event, "table_name")
        operation = _required_text(event, "operation")
        timestamp = _required_text(event, "timestamp")
        try:
            record_count = int(event.get("record_count", ""))
        except (TypeError, ValueError) as error:
            raise ValueError("O campo record_count deve ser um inteiro.") from error
        if record_count < 0:
            raise ValueError("O campo record_count não pode ser negativo.")

        signals = _signals(detection.rule_labels)
        risk_label = assessment.risk_level
        confidence = assessment.confidence
        security_priority = PRIORITIES["security_team"][risk_label]
        privacy_priority = PRIORITIES["data_protection_officer"][risk_label]
        manager_priority = PRIORITIES["manager"][risk_label]

        messages: dict[Audience, tuple[str, str, Priority]] = {
            "security_team": (
                "Investigar acesso sinalizado",
                (
                    f"Evento {event_id}: risco {risk_label} "
                    f"(confiança {confidence:.0%}). Sinais: {signals}. "
                    f"Papel={role}; tabela={table_name}; operação={operation}; "
                    f"registros={record_count}; horário={timestamp}. "
                    "Validar o contexto e a sequência de acessos antes de agir."
                ),
                security_priority,
            ),
            "data_protection_officer": (
                "Avaliar contexto de proteção de dados",
                (
                    f"Foi sinalizado um acesso à tabela {table_name} pelo papel "
                    f"{role} ({risk_label}). Sinais: {signals}. "
                    "Avalie o contexto e siga o fluxo interno de análise. "
                    "A classificação automatizada não confirma incidente nem "
                    "determina obrigação legal."
                ),
                privacy_priority,
            ),
            "manager": (
                "Acompanhar evento de risco",
                (
                    f"Um evento de acesso recebeu risco {risk_label} e prioridade "
                    f"{manager_priority}. A equipe técnica deve validar o alerta; "
                    "defina responsável e prazo para retorno. O sistema não "
                    "determina descumprimento nem impacto."
                ),
                manager_priority,
            ),
        }

        return [
            Alert(
                event_id=event_id,
                audience=audience,
                audience_label=AUDIENCE_LABELS[audience],
                priority=priority,
                risk_level=risk_label,
                confidence=confidence,
                title=title,
                message=message,
            )
            for audience, (title, message, priority) in messages.items()
        ]
