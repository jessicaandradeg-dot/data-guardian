"""Encadeia os agentes de detecção, risco, alerta e mitigação."""

from dataclasses import dataclass
from typing import Mapping, Sequence

from src.agents.alert import Alert, AlertAgent
from src.agents.detector import DetectionResult, DetectorAgent
from src.agents.mitigation import MitigationAgent, MitigationRecommendation
from src.agents.risk import RiskAgent, RiskAssessment


@dataclass(frozen=True)
class PipelineResult:
    """Saídas dos agentes para um evento processado."""

    event_id: str
    detection: DetectionResult
    risk: RiskAssessment
    alerts: tuple[Alert, ...]
    recommendations: tuple[MitigationRecommendation, ...]


class DataGuardianOrchestrator:
    """Treina e executa a sequência principal dos agentes."""

    def __init__(
        self,
        *,
        detector: DetectorAgent | None = None,
        risk_agent: RiskAgent | None = None,
        alert_agent: AlertAgent | None = None,
        mitigation_agent: MitigationAgent | None = None,
    ) -> None:
        """Configura agentes padrão ou implementações fornecidas pelo chamador."""
        self._detector = detector or DetectorAgent()
        self._risk_agent = risk_agent or RiskAgent()
        self._alert_agent = alert_agent or AlertAgent()
        self._mitigation_agent = mitigation_agent or MitigationAgent()
        self._is_fitted = False

    def fit(self, training_events: Sequence[Mapping[str, object]]) -> None:
        """Treina os modelos com eventos sintéticos pseudonimizados e rotulados."""
        self._is_fitted = False
        if not training_events:
            raise ValueError("A amostra de treinamento não pode estar vazia.")

        reference_events = [
            event for event in training_events if event.get("anomaly_type") == ""
        ]
        if len(reference_events) < 2:
            raise ValueError(
                "São necessários ao menos dois eventos normais para o baseline."
            )

        self._detector.fit(reference_events)
        detections = self._detector.detect(training_events)
        self._risk_agent.fit(training_events, detections)
        self._is_fitted = True

    def run(
        self,
        events: Sequence[Mapping[str, object]],
    ) -> list[PipelineResult]:
        """Executa os agentes em sequência para eventos pseudonimizados."""
        if not self._is_fitted:
            raise RuntimeError("Chame fit() com dados de treinamento antes de run().")
        if not events:
            return []

        detections = self._detector.detect(events)
        assessments = self._risk_agent.predict(events, detections)
        results: list[PipelineResult] = []

        for event, detection, assessment in zip(events, detections, assessments):
            event_id_value = event.get("event_id")
            if not isinstance(event_id_value, str) or not event_id_value.strip():
                raise ValueError("O campo event_id deve ser um texto não vazio.")
            alerts = self._alert_agent.create_alerts(event, detection, assessment)
            recommendations = self._mitigation_agent.recommend(
                event,
                detection,
                assessment,
            )
            results.append(
                PipelineResult(
                    event_id=event_id_value,
                    detection=detection,
                    risk=assessment,
                    alerts=tuple(alerts),
                    recommendations=tuple(recommendations),
                )
            )

        return results
