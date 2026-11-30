from src.utils.event_utils import SecurityEvent
from src.detection.windows.windows_event_detector import (
    detect_windows_events,
)
from src.parsers.windows_event_parser import parse_windows_events


def test_4732_regular_group_is_not_administrators():
    event = SecurityEvent(
        timestamp="2026-11-26T07:00:00Z",
        source="Windows",
        event_type="4732",
        username="test_user",
        hostname="WIN-DC01",
        target_sid="S-1-5-32-545",
        member_sid="S-1-5-21-111-222-333-1105",
        raw_event="User added to Administrators group",
    )

    findings = detect_windows_events([event])

    assert not any(
        finding.title == "User Added to Administrators Group"
        and finding.severity == "critical"
        for finding in findings
    )


def test_4732_builtin_administrators_is_detected():
    event = SecurityEvent(
        timestamp="2026-07-16T13:00:00.123456789+03:00",
        source="Windows",
        event_type="4732",
        username="administrator",
        hostname="WIN-DC01",
        target_sid="S-1-5-32-544",
        member_sid="S-1-5-21-111-222-333-1105",
        raw_event="A member was added to a security-enabled local group",
    )

    findings = detect_windows_events([event])

    assert len(findings) == 1

    finding = findings[0]

    assert finding.title == "User Added to Administrators Group"
    assert finding.severity == "critical"

    expected_time = "2026-07-16T10:00:00.123456789+00:00"

    assert finding.first_seen == expected_time
    assert finding.last_seen == expected_time

    assert "compromise" not in finding.description.lower()


def test_4732_missing_target_sid_does_not_claim_administrators():
    event = SecurityEvent(
        timestamp="2026-07-16T13:00:00Z",
        source="Windows",
        event_type="4732",
        hostname="WIN-DC01",
        username="administrator",
        member_sid="S-1-5-21-111-222-333-1105",
        raw_event="User added to Administrators group",
    )

    findings = detect_windows_events([event])

    assert not any(
        finding.title == "User Added to Administrators Group"
        for finding in findings
    )


def test_4732_member_sid_cannot_replace_target_sid():
    event = SecurityEvent(
        timestamp="2026-07-16T13:00:00Z",
        source="Windows",
        event_type="4732",
        hostname="WIN-DC01",
        username="administrator",
        target_sid="S-1-5-32-545",
        member_sid="S-1-5-32-544",
        raw_event="User added to Administrators group",
    )

    findings = detect_windows_events([event])

    assert not any(
        finding.title == "User Added to Administrators Group"
        for finding in findings
    )


def test_4732_csv_to_detector_uses_target_sid(tmp_path):
    csv_file = tmp_path / "windows_groups.csv"

    csv_file.write_text(
        "timestamp,event_id,computer,username,src_ip,"
        "logon_type,process_name,message,target_sid,member_sid\n"
        "2026-07-16T10:00:00Z,4732,WIN-DC01,administrator,"
        "192.168.1.20,0,net.exe,User added to Administrators group,"
        "S-1-5-32-545,S-1-5-21-111-222-333-1105\n"
        "2026-07-16T10:01:00Z,4732,WIN-DC01,administrator,"
        "192.168.1.20,0,net.exe,Member added to local group,"
        "S-1-5-32-544,S-1-5-21-111-222-333-1106\n",
        encoding="utf-8",
    )

    events = parse_windows_events(str(csv_file))

    assert len(events) == 2
    assert events[0].target_sid == "S-1-5-32-545"
    assert events[1].target_sid == "S-1-5-32-544"

    findings = detect_windows_events(events)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.title == "User Added to Administrators Group"
    assert finding.severity == "critical"
    assert finding.first_seen == "2026-07-16T10:01:00+00:00"
    assert finding.last_seen == "2026-07-16T10:01:00+00:00"
