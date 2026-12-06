import pytest

from src.utils.event_utils import SecurityEvent
from src.parsers.nmap_parser import parse_nmap_xml
from src.detection.nmap.unknown_ip_detector import detect_unknown_ips
from src.detection.nmap.critical_port_detector import detect_critical_ports
from src.correlation.threat_correlation import correlate_threats
from src.models.threat_finding import ThreatFinding


def test_correlate_unknown_ip_with_critical_port():
    events = parse_nmap_xml("data/raw/network/nmap_scan.xml")

    unknown_events = detect_unknown_ips(
        events,
        "config/whitelist.json"
    )

    critical_events = detect_critical_ports(
        events,
        "config/critical_ports.json"
    )

    correlated = correlate_threats(
        unknown_events,
        critical_events
    )

    correlated = [
        finding
        for finding in correlated
        if finding.title == "Unknown host with exposed critical service"
    ]

    assert len(correlated) == 1
    assert isinstance(correlated[0], ThreatFinding)
    assert correlated[0].ip == "192.168.1.77"
    assert correlated[0].port == 3389
    assert correlated[0].severity == "critical"


def test_correlation_title_and_recommendation_exist():
    events = parse_nmap_xml("data/raw/network/nmap_scan.xml")

    unknown_events = detect_unknown_ips(
        events,
        "config/whitelist.json"
    )

    critical_events = detect_critical_ports(
        events,
        "config/critical_ports.json"
    )

    correlated = correlate_threats(
        unknown_events,
        critical_events
    )

    correlated = [
        finding
        for finding in correlated
        if finding.title == "Unknown host with exposed critical service"
    ]

    assert "Unknown host" in correlated[0].title
    assert correlated[0].recommendation != ""


@pytest.mark.parametrize(
    "scope,start,end",
    [
        (
            "host",
            "2026-06-29T09:02:00+00:00",
            "2026-06-29T09:03:00+00:00",
        ),
        (
            "scan",
            "2026-06-29T09:00:00+00:00",
            "2026-06-29T09:10:00+00:00",
        ),
        (
            None,
            None,
            None,
        ),
    ],
)


def test_nmap_correlation_preserves_observation_provenance(
    scope,
    start,
    end,
):
    event = SecurityEvent(
        timestamp="",
        source="nmap",
        event_type="open_port",
        src_ip="192.0.2.17",
        dst_port=3389,
        hostname="unknown-host",
        observation_start=start,
        observation_end=end,
        observation_scope=scope,
    )

    findings = correlate_threats(
        unknown_events=[event],
        critical_events=[event],
    )

    assert len(findings) == 1

    finding = findings[0]

    assert finding.observation_start == start
    assert finding.observation_end == end
    assert finding.observation_scope == scope

    # A scan interval is not an exact event timestamp.
    assert finding.first_seen is None
    assert finding.last_seen is None


@pytest.mark.parametrize(
    "critical_scope,critical_start,critical_end",
    [
        (
            "scan",
            "2026-06-29T09:02:00+00:00",
            "2026-06-29T09:03:00+00:00",
        ),
        (
            "host",
            "2026-06-29T09:02:00+00:00",
            "2026-06-29T09:04:00+00:00",
        ),
        (
            None,
            None,
            None,
        ),
    ],
)


def test_nmap_correlation_rejects_conflicting_observation_metadata(
    critical_scope,
    critical_start,
    critical_end,
):
    unknown = SecurityEvent(
        timestamp="",
        source="nmap",
        event_type="open_port",
        src_ip="192.0.2.17",
        dst_port=3389,
        observation_start="2026-06-29T09:02:00+00:00",
        observation_end="2026-06-29T09:03:00+00:00",
        observation_scope="host",
    )

    critical = SecurityEvent(
        timestamp="",
        source="nmap",
        event_type="open_port",
        src_ip="192.0.2.17",
        dst_port=3389,
        observation_start=critical_start,
        observation_end=critical_end,
        observation_scope=critical_scope,
    )

    findings = correlate_threats(
        unknown_events=[unknown],
        critical_events=[critical],
    )

    assert len(findings) == 2

    by_title = {
        finding.title: finding
        for finding in findings
    }

    assert set(by_title) == {
        "Configured critical service observed",
        "Unknown host observed",
    }

    critical_finding = by_title[
        "Configured critical service observed"
    ]
    unknown_finding = by_title[
        "Unknown host observed"
    ]

    assert critical_finding.observation_scope == critical_scope
    assert critical_finding.observation_start == critical_start
    assert critical_finding.observation_end == critical_end

    assert unknown_finding.observation_scope == "host"
    assert unknown_finding.observation_start == (
        "2026-06-29T09:02:00+00:00"
    )
    assert unknown_finding.observation_end == (
        "2026-06-29T09:03:00+00:00"
    )

    assert all(
        finding.first_seen is None
        and finding.last_seen is None
        for finding in findings
    )

def test_nmap_correlation_preserves_distinct_critical_ports():
    ip = "192.0.2.77"

    events = [
        SecurityEvent(
            timestamp="",
            source="nmap",
            event_type="open_port",
            src_ip=ip,
            dst_port=port,
            hostname="test-host",
        )
        for port in (22, 445)
    ]

    findings = correlate_threats(
        unknown_events=events,
        critical_events=events,
    )

    assert len(findings) == 2

    assert sorted(
        finding.port
        for finding in findings
    ) == [22, 445]

    assert all(
        finding.ip == ip
        for finding in findings
    )

    assert all(
        finding.first_seen is None
        and finding.last_seen is None
        for finding in findings
    )


def test_nmap_known_host_critical_port_is_not_silently_dropped():
    critical = SecurityEvent(
        timestamp="",
        source="nmap",
        event_type="open_port",
        src_ip="192.0.2.10",
        dst_port=445,
        hostname="known-server",
    )

    findings = correlate_threats(
        unknown_events=[],
        critical_events=[critical],
    )

    assert len(findings) == 1
    assert findings[0].ip == "192.0.2.10"
    assert findings[0].port == 445
    assert findings[0].hostname == "known-server"
    assert "Unknown host" not in findings[0].title
    assert findings[0].first_seen is None
    assert findings[0].last_seen is None


def test_nmap_unknown_host_without_critical_ports_is_preserved():
    ip = "192.0.2.88"

    unknown_events = [
        SecurityEvent(
            timestamp="",
            source="nmap",
            event_type="open_port",
            src_ip=ip,
            dst_port=port,
            hostname="unregistered-host",
        )
        for port in (8080, 8443)
    ]

    findings = correlate_threats(
        unknown_events=unknown_events,
        critical_events=[],
    )

    assert len(findings) == 2

    assert sorted(
        finding.port for finding in findings
    ) == [8080, 8443]

    assert all(
        finding.ip == ip
        for finding in findings
    )

    assert all(
        finding.hostname == "unregistered-host"
        for finding in findings
    )

    assert all(
        "Unknown host" in finding.title
        for finding in findings
    )

    assert all(
        finding.first_seen is None
        and finding.last_seen is None
        for finding in findings
    )


def test_nmap_correlation_deduplicates_same_event_reference():
    event = SecurityEvent(
        timestamp="",
        source="nmap",
        event_type="open_port",
        src_ip="192.0.2.77",
        dst_port=445,
        protocol="TCP",
        hostname="duplicate-host",
    )

    findings = correlate_threats(
        unknown_events=[event, event],
        critical_events=[event, event],
    )

    assert len(findings) == 1

    finding = findings[0]

    assert finding.ip == "192.0.2.77"
    assert finding.port == 445
    assert finding.severity == "critical"
    assert finding.first_seen is None
    assert finding.last_seen is None


def test_nmap_preserves_same_port_across_distinct_observations():
    ip = "192.0.2.77"

    intervals = [
        (
            "2026-12-01T09:00:00+00:00",
            "2026-12-01T09:02:00+00:00",
        ),
        (
            "2026-12-01T11:00:00+00:00",
            "2026-12-01T11:03:00+00:00",
        ),
    ]

    events = [
        SecurityEvent(
            timestamp="",
            source="nmap",
            event_type="open_port",
            src_ip=ip,
            dst_port=445,
            protocol="TCP",
            hostname="test-host",
            observation_scope="host",
            observation_start=start,
            observation_end=end,
        )
        for start, end in intervals
    ]

    findings = correlate_threats(
        unknown_events=events,
        critical_events=events,
    )

    assert len(findings) == 2
    assert all(finding.port == 445 for finding in findings)

    assert {
        (finding.observation_start, finding.observation_end)
        for finding in findings
    } == set(intervals)

    assert all(
        finding.first_seen is None
        and finding.last_seen is None
        for finding in findings
    )


def test_nmap_preserves_separate_events_without_time():
    events = [
        SecurityEvent(
            timestamp="",
            source="nmap",
            event_type="open_port",
            src_ip="192.0.2.88",
            dst_port=445,
            protocol="TCP",
        )
        for _ in range(2)
    ]

    assert events[0] is not events[1]

    findings = correlate_threats(
        unknown_events=events,
        critical_events=events,
    )

    assert len(findings) == 2
    assert all(finding.port == 445 for finding in findings)
    assert all(
        finding.observation_start is None
        and finding.observation_end is None
        for finding in findings
    )


def test_nmap_preserves_distinct_events_with_same_interval():
    events = [
        SecurityEvent(
            timestamp="",
            source="nmap",
            event_type="open_port",
            src_ip="192.0.2.99",
            dst_port=445,
            protocol="TCP",
            observation_scope="host",
            observation_start="2026-12-01T09:00:00+00:00",
            observation_end="2026-12-01T09:02:00+00:00",
        )
        for _ in range(2)
    ]

    assert events[0] is not events[1]

    findings = correlate_threats(
        unknown_events=events,
        critical_events=events,
    )

    assert len(findings) == 2
    assert all(
        finding.observation_start
        == "2026-12-01T09:00:00+00:00"
        for finding in findings
    )
