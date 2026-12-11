"""Testes de privacidade, agentes e robustez do pipeline sintético."""

import random
from collections.abc import Sequence

import pytest
from sklearn.metrics import average_precision_score

from src.agents.alert import AlertAgent
from src.agents.detector import DetectionResult, DetectorAgent
from src.agents.mitigation import MitigationAgent
from src.agents.risk import RiskAgent
from src.data.generate import generate_events
from src.monitoring.continuous import population_stability_index
from src.privacy.pseudonymize import pseudonymize_event, pseudonymize_identifier

SALT = b"pytest-synthetic-salt-with-more-than-16-bytes"
KNOWN_ANOMALIES = (
    "off_hours",
    "bulk_export",
    "privilege_escalation",
    "unauthorized_table",
    "query_burst",
    "behavior_drift",
)


@pytest.fixture(scope="module")
def event_data() -> list[dict[str, str]]:
    """Cria eventos determinísticos e pseudonimiza antes dos agentes."""
    events = generate_events(n_events=1_000, seed=42)
    text_events = [
        {
            key: str(value).lower() if isinstance(value, bool) else str(value)
            for key, value in event.items()
        }
        for event in events
    ]
    return [pseudonymize_event(event, SALT) for event in text_events]


@pytest.fixture(scope="module")
def detector_results(
    event_data: list[dict[str, str]],
) -> tuple[DetectorAgent, list[DetectionResult]]:
    """Treina o detector em eventos normais e detecta a amostra."""
    reference = [event for event in event_data if not event["anomaly_type"]]
    detector = DetectorAgent()
    detector.fit(reference)
    return detector, detector.detect(event_data)


@pytest.fixture(scope="module")
def risk_agent(
    event_data: list[dict[str, str]],
    detector_results: tuple[DetectorAgent, list[DetectionResult]],
) -> RiskAgent:
    """Treina o classificador com os rótulos sintéticos conhecidos."""
    agent = RiskAgent()
    agent.fit(event_data, detector_results[1])
    return agent


def _binary_metrics(
    truth: Sequence[bool],
    predictions: Sequence[bool],
    scores: Sequence[float],
) -> dict[str, float]:
    """Calcula métricas binárias para um tipo de anomalia."""
    true_positive = sum(actual and predicted for actual, predicted in zip(truth, predictions))
    false_positive = sum(not actual and predicted for actual, predicted in zip(truth, predictions))
    false_negative = sum(actual and not predicted for actual, predicted in zip(truth, predictions))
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
    pr_auc = average_precision_score(truth, scores) if any(truth) else 0.0
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "pr_auc": pr_auc,
    }


def _bootstrap_intervals(
    truth: Sequence[bool],
    predictions: Sequence[bool],
    scores: Sequence[float],
    *,
    repetitions: int = 100,
) -> dict[str, tuple[float, float]]:
    """Calcula intervalos percentis de 95% por bootstrap de eventos."""
    rng = random.Random(42)
    samples: dict[str, list[float]] = {
        metric: [] for metric in ("precision", "recall", "f1", "pr_auc")
    }
    for _ in range(repetitions):
        indices = [rng.randrange(len(truth)) for _ in truth]
        metrics = _binary_metrics(
            [truth[index] for index in indices],
            [predictions[index] for index in indices],
            [scores[index] for index in indices],
        )
        for metric, value in metrics.items():
            samples[metric].append(value)

    intervals: dict[str, tuple[float, float]] = {}
    for metric, values in samples.items():
        values.sort()
        lower = values[round(0.025 * (len(values) - 1))]
        upper = values[round(0.975 * (len(values) - 1))]
        intervals[metric] = (lower, upper)
    return intervals


def test_pseudonymization_is_stable_and_scoped() -> None:
    """Hashes são reproduzíveis e separados por tipo de identificador."""
    user_hash = pseudonymize_identifier("synthetic_user", SALT, namespace="user_id")
    repeated_hash = pseudonymize_identifier("synthetic_user", SALT, namespace="user_id")
    ip_hash = pseudonymize_identifier("synthetic_user", SALT, namespace="ip_address")

    assert user_hash == repeated_hash
    assert user_hash != ip_hash
    assert "synthetic_user" not in user_hash


def test_detector_detects_all_synthetic_anomaly_rules(
    event_data: list[dict[str, str]],
    detector_results: tuple[DetectorAgent, list[DetectionResult]],
) -> None:
    """As seis anomalias injetadas possuem ao menos uma regra observada."""
    found = {label for result in detector_results[1] for label in result.rule_labels}

    assert set(KNOWN_ANOMALIES) <= found
    assert len(detector_results[1]) == len(event_data)


def test_detector_rejects_raw_identifiers() -> None:
    """A modelagem não aceita IDs sem pseudonimização HMAC."""
    raw_events = generate_events(n_events=100, seed=3)

    with pytest.raises(ValueError, match="pseudonimizado"):
        DetectorAgent().fit(raw_events[:2])


def test_detector_reports_missing_required_values(
    event_data: list[dict[str, str]],
    detector_results: tuple[DetectorAgent, list[DetectionResult]],
) -> None:
    """Campos obrigatórios ausentes causam erro explícito, não valor padrão."""
    missing_ip = dict(event_data[0])
    del missing_ip["ip_address"]
    missing_volume = dict(event_data[0])
    del missing_volume["record_count"]

    with pytest.raises(ValueError, match="ip_address"):
        detector_results[0].detect([missing_ip])
    with pytest.raises(ValueError, match="record_count"):
        detector_results[0].detect([missing_volume])


def test_detector_handles_noise_and_flags_disguised_off_hours(
    event_data: list[dict[str, str]],
    detector_results: tuple[DetectorAgent, list[DetectionResult]],
) -> None:
    """Volume ruidoso é processável e horário anômalo aciona regra explícita."""
    detector = detector_results[0]
    normal = next(event for event in event_data if not event["anomaly_type"])
    noisy = dict(normal)
    noisy["record_count"] = str(int(noisy["record_count"]) + 3)
    assert len(detector.detect([noisy])) == 1

    disguised = dict(normal)
    disguised["timestamp"] = "2025-01-01T02:15:00+00:00"
    result = detector.detect([disguised])[0]
    assert "off_hours" in result.rule_labels
    assert result.is_anomaly


def test_detector_respects_z_score_thresholds(
    event_data: list[dict[str, str]],
) -> None:
    """Um limiar z-score baixo sinaliza pelo menos tanto quanto um alto."""
    reference = [event for event in event_data if not event["anomaly_type"]]
    candidate = dict(reference[0])
    candidate["record_count"] = "100"
    low_threshold = DetectorAgent(z_threshold=1.0)
    high_threshold = DetectorAgent(z_threshold=100.0)
    low_threshold.fit(reference)
    high_threshold.fit(reference)

    assert low_threshold.detect([candidate])[0].baseline_anomaly
    assert not high_threshold.detect([candidate])[0].baseline_anomaly


def test_risk_probabilities_and_shap_explanations(
    event_data: list[dict[str, str]],
    detector_results: tuple[DetectorAgent, list[DetectionResult]],
    risk_agent: RiskAgent,
) -> None:
    """Probabilidades calibradas somam um e SHAP retorna contribuições."""
    sample_events = event_data[:5]
    sample_detections = detector_results[1][:5]
    assessments = risk_agent.predict(sample_events, sample_detections)
    explanation = risk_agent.explain(
        sample_events[0],
        sample_detections[0],
        top_k=3,
    )

    assert len(assessments) == len(sample_events)
    assert all(
        sum(assessment.probabilities.values()) == pytest.approx(1.0)
        for assessment in assessments
    )
    assert len(explanation) == 3
    assert all(item.feature and isinstance(item.contribution, float) for item in explanation)


def test_alerts_and_mitigations_exclude_user_and_ip(
    event_data: list[dict[str, str]],
    detector_results: tuple[DetectorAgent, list[DetectionResult]],
    risk_agent: RiskAgent,
) -> None:
    """Textos e ações não reproduzem identificadores pseudonimizados."""
    index = next(
        index
        for index, event in enumerate(event_data)
        if event["anomaly_type"] == "bulk_export"
    )
    event = event_data[index]
    detection = detector_results[1][index]
    assessment = risk_agent.predict([event], [detection])[0]
    alerts = AlertAgent().create_alerts(event, detection, assessment)
    recommendations = MitigationAgent().recommend(event, detection, assessment)
    output = " ".join(
        [alert.message for alert in alerts]
        + [action for item in recommendations for action in item.actions]
    )

    assert len(alerts) == 3
    assert recommendations
    assert all(item.requires_human_review for item in recommendations)
    assert event["user_id"] not in output
    assert event["ip_address"] not in output


@pytest.mark.parametrize("anomaly_type", KNOWN_ANOMALIES)
def test_metrics_by_anomaly_type_include_bootstrap_intervals(
    anomaly_type: str,
    event_data: list[dict[str, str]],
    detector_results: tuple[DetectorAgent, list[DetectionResult]],
) -> None:
    """Precision, recall, F1 e PR-AUC têm intervalos bootstrap por classe."""
    truth = [event["anomaly_type"] == anomaly_type for event in event_data]
    predictions = [result.is_anomaly for result in detector_results[1]]
    scores = [result.anomaly_score for result in detector_results[1]]
    metrics = _binary_metrics(truth, predictions, scores)
    intervals = _bootstrap_intervals(truth, predictions, scores)

    assert set(metrics) == {"precision", "recall", "f1", "pr_auc"}
    assert set(intervals) == set(metrics)
    for lower, upper in intervals.values():
        assert 0.0 <= lower <= upper <= 1.0


def test_psi_is_low_for_same_distribution_and_high_after_shift() -> None:
    """PSI distingue uma amostra estável de uma distribuição deslocada."""
    reference = [float(value) for value in range(1, 101)]
    shifted = [float(value) for value in range(1_000, 1_100)]

    assert population_stability_index(reference, reference) == pytest.approx(0.0)
    assert population_stability_index(reference, shifted) > 0.2
