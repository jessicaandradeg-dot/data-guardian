"""Recomendações offline de mitigação sujeitas à revisão humana."""

import math
from dataclasses import dataclass
from typing import Literal, Mapping

from src.agents.detector import DetectionResult
from src.agents.risk import RiskAssessment, RiskLevel

ThreatType = Literal[
    "off_hours",
    "bulk_export",
    "privilege_escalation",
    "unauthorized_table",
    "query_burst",
    "behavior_drift",
    "model_score",
]

MITIGATION_CATALOG: dict[ThreatType, tuple[str, ...]] = {
    "off_hours": (
        "Confirme se havia manutenção, plantão ou tarefa agendada.",
        "Revise os eventos relacionados antes de alterar permissões.",
    ),
    "bulk_export": (
        "Valide a finalidade e a autorização da exportação com a área responsável.",
        "Considere pausar novas exportações até a revisão humana.",
        "Preserve os registros de auditoria para análise.",
    ),
    "privilege_escalation": (
        "Verifique a solicitação de privilégio com um administrador autorizado.",
        "Considere suspender a concessão pendente após aprovação humana.",
        "Preserve os registros de auditoria relacionados.",
    ),
    "unauthorized_table": (
        "Confirme a necessidade de acesso com o responsável pela tabela.",
        "Revise o papel e as permissões efetivas antes de qualquer alteração.",
    ),
    "query_burst": (
        "Verifique se a rajada corresponde a uma tarefa em lote ou repetição automática.",
        "Considere aplicar limitação temporária de consultas após validação humana.",
    ),
    "behavior_drift": (
        "Compare o padrão observado com mudanças legítimas de função ou processo.",
        "Revise o baseline antes de atualizar regras ou modelos.",
    ),
    "model_score": (
        "Inspecione as features e os sinais corroborantes que elevaram o score.",
        "Colete contexto adicional antes de tomar uma medida operacional.",
    ),
}
RULE_TO_THREAT: dict[str, ThreatType] = {
    threat: threat for threat in MITIGATION_CATALOG
}


@dataclass(frozen=True)
class MitigationRecommendation:
    """Recomendação catalogada para análise de um evento."""

    event_id: str
    threat_type: ThreatType
    risk_level: RiskLevel
    confidence: float
    actions: tuple[str, ...]
    requires_human_review: bool


def _required_text(event: Mapping[str, object], field: str) -> str:
    """Obtém um campo textual obrigatório."""
    value = event.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"O campo {field} deve ser um texto não vazio.")
    return value


class MitigationAgent:
    """Seleciona recomendações de catálogo sem executar ações."""

    def recommend(
        self,
        event: Mapping[str, object],
        detection: DetectionResult,
        assessment: RiskAssessment,
    ) -> list[MitigationRecommendation]:
        """Retorna recomendações para eventos que exigem revisão."""
        event_id = _required_text(event, "event_id")
        if event_id != detection.event_id or event_id != assessment.event_id:
            raise ValueError("Os resultados recebidos não correspondem ao evento.")
        if not math.isfinite(assessment.confidence) or not 0 <= assessment.confidence <= 1:
            raise ValueError("A confiança deve estar entre 0 e 1.")
        if assessment.risk_level not in {"baixo", "medio", "alto", "critico"}:
            raise ValueError("Nível de risco não reconhecido.")
        if not detection.is_anomaly and assessment.risk_level == "baixo":
            return []

        threats: list[ThreatType] = []
        for label in detection.rule_labels:
            threat = RULE_TO_THREAT.get(label)
            if threat is not None and threat not in threats:
                threats.append(threat)
        if not threats:
            threats.append("model_score")

        return [
            MitigationRecommendation(
                event_id=event_id,
                threat_type=threat,
                risk_level=assessment.risk_level,
                confidence=assessment.confidence,
                actions=MITIGATION_CATALOG[threat],
                requires_human_review=True,
            )
            for threat in threats
        ]
