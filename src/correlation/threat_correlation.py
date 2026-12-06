
from src.models.threat_finding import ThreatFinding
from src.utils.event_utils import SecurityEvent


def _observation_fields(event: SecurityEvent) -> dict:
    if (
        event.observation_scope not in ("host", "scan")
        or event.observation_start is None
        or event.observation_end is None
        or event.observation_start > event.observation_end
    ):
        return {}

    return {
        "observation_start": event.observation_start,
        "observation_end": event.observation_end,
        "observation_scope": event.observation_scope,
    }


def correlate_threats(
    unknown_events: list[SecurityEvent],
    critical_events: list[SecurityEvent],
) -> list[ThreatFinding]:
    findings: list[ThreatFinding] = []

    unknown_ids = {id(event) for event in unknown_events}
    critical_ids = {id(event) for event in critical_events}

    seen_critical_ids: set[int] = set()

    for critical in critical_events:
        event_id = id(critical)

        if event_id in seen_critical_ids:
            continue

        seen_critical_ids.add(event_id)

        is_unknown = event_id in unknown_ids
        observation = _observation_fields(critical)

        if is_unknown:
            title = "Unknown host with exposed critical service"
            severity = "critical"
            description = (
                f"Host {critical.src_ip} exposes "
                f"critical port {critical.dst_port}."
            )
            recommendation = (
                "Verify asset inventory, restrict access "
                "and investigate host."
            )
        else:
            title = "Configured critical service observed"
            severity = critical.severity
            description = (
                f"Host {critical.src_ip} exposes "
                f"configured critical port {critical.dst_port}."
            )
            recommendation = (
                "Review service exposure and verify "
                "the applicable access policy."
            )

        findings.append(
            ThreatFinding(
                title=title,
                severity=severity,
                description=description,
                source="Threat Correlation Engine",
                ip=critical.src_ip,
                hostname=critical.hostname,
                port=critical.dst_port,
                recommendation=recommendation,
                **observation,
            )
        )

    seen_unknown_ids: set[int] = set()

    for unknown in unknown_events:
        event_id = id(unknown)

        if (
            event_id in seen_unknown_ids
            or event_id in critical_ids
        ):
            continue

        seen_unknown_ids.add(event_id)

        findings.append(
            ThreatFinding(
                title="Unknown host observed",
                severity="high",
                description=(
                    f"Host {unknown.src_ip} is not present "
                    "in the configured asset inventory. "
                    f"Observed open port {unknown.dst_port}."
                ),
                source="Threat Correlation Engine",
                ip=unknown.src_ip,
                hostname=unknown.hostname,
                port=unknown.dst_port,
                recommendation=(
                    "Verify host identity and inventory status."
                ),
                **_observation_fields(unknown),
            )
        )

    return findings
