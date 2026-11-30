import pytest

from src.utils.event_utils import SecurityEvent
from src.detection.windows.windows_event_detector import (
    detect_windows_events,
)
from src.parsers.windows_event_parser import parse_windows_events


def test_4688_normal_powershell_is_not_high_severity():
    event = SecurityEvent(
        timestamp="2026-07-16T10:00:00Z",
        source="Windows",
        event_type="4688",
        hostname="WIN-DC01",
        username="administrator",
        raw_event="Process created: powershell.exe",
        process_name="powershell.exe",
    )

    findings = detect_windows_events([event])

    assert len(findings) == 1
    assert findings[0].title == "PowerShell Process Creation Observed"
    assert findings[0].severity == "low"

    assert all(
        finding.severity not in {"high", "critical"}
        for finding in findings
    )

    assert all(
        "compromise" not in (
            finding.title + " " + finding.description
        ).lower()
        for finding in findings
    )


def test_4688_powershell_mentioned_but_not_executed():
    event = SecurityEvent(
        timestamp="2026-07-16T10:00:00Z",
        source="Windows",
        event_type="4688",
        hostname="WIN-DC01",
        username="administrator",
        process_name="cmd.exe",
        raw_event=(
            "Process created: cmd.exe. "
            "Message mentions powershell.exe."
        ),
    )

    findings = detect_windows_events([event])

    assert not any(
        finding.title == "PowerShell Process Creation Observed"
        for finding in findings
    )


@pytest.mark.parametrize(
    "process_name",
    [
        "powershell.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r'"C:\Windows\System32\WindowsPowerShell\v1.0\POWERSHELL.EXE"',
    ],
)
def test_4688_identifies_powershell_from_process_path(process_name):
    event = SecurityEvent(
        timestamp="2026-07-16T10:00:00Z",
        source="Windows",
        event_type="4688",
        hostname="WIN-DC01",
        username="administrator",
        process_name=process_name,
        raw_event="Process created",
    )

    findings = detect_windows_events([event])

    assert len(findings) == 1
    assert findings[0].title == (
        "PowerShell Process Creation Observed"
    )
    assert findings[0].severity == "low"


def test_4688_missing_process_name_does_not_infer_powershell():
    event = SecurityEvent(
        timestamp="2026-07-16T10:00:00Z",
        source="Windows",
        event_type="4688",
        hostname="WIN-DC01",
        username="administrator",
        process_name=None,
        raw_event="Process created: powershell.exe",
    )

    findings = detect_windows_events([event])

    assert findings == []


def test_4688_csv_pipeline_uses_structured_process_name(tmp_path):
    csv_file = tmp_path / "windows_4688.csv"

    csv_file.write_text(
        "timestamp,event_id,computer,username,src_ip,"
        "logon_type,process_name,message\n"
        "2026-07-16T10:00:00Z,4688,WIN-DC01,administrator,"
        "192.0.2.10,0,cmd.exe,PowerShell mentioned in message\n"
        "2026-07-16T10:01:00.123456789Z,4688,WIN-DC01,"
        "administrator,192.0.2.10,0,powershell.exe,"
        "Process created\n",
        encoding="utf-8",
    )

    events = parse_windows_events(str(csv_file))

    assert len(events) == 2
    assert events[0].process_name == "cmd.exe"
    assert events[1].process_name == "powershell.exe"

    findings = detect_windows_events(events)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.title == "PowerShell Process Creation Observed"
    assert finding.severity == "low"

    expected_time = "2026-07-16T10:01:00.123456789+00:00"

    assert finding.first_seen == expected_time
    assert finding.last_seen == expected_time
