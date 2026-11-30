from src.parsers.windows_event_parser import parse_windows_events


def test_parse_windows_events_returns_events():
    events = parse_windows_events(
        "data/raw/windows/security_events.csv"
    )

    assert len(events) == 7


def test_successful_logon_event():
    event = parse_windows_events(
        "data/raw/windows/security_events.csv"
    )[0]

    assert event.source == "Windows"
    assert event.event_type == "4624"
    assert event.username == "administrator"
    assert event.hostname == "WIN-DC01"
    assert event.src_ip == "192.168.1.10"
    assert event.raw_event == "Successful logon: winlogon.exe"


def test_failed_logon_event():
    event = parse_windows_events(
        "data/raw/windows/security_events.csv"
    )[1]

    assert event.event_type == "4625"
    assert event.src_ip == "203.0.113.15"
    assert event.raw_event == "Failed logon: winlogon.exe"


def test_user_created_event():
    event = parse_windows_events(
        "data/raw/windows/security_events.csv"
    )[3]

    assert event.event_type == "4720"
    assert event.username == "temp_admin"
    assert event.raw_event == "User account created: net.exe"


def test_admin_group_change_event():
    event = parse_windows_events(
        "data/raw/windows/security_events.csv"
    )[4]

    assert event.event_type == "4732"
    assert event.username == "temp_admin"
    assert "Administrators" in event.raw_event


def test_powershell_process_event():
    event = parse_windows_events(
        "data/raw/windows/security_events.csv"
    )[5]

    assert event.event_type == "4688"
    assert event.username == "administrator"
    assert event.raw_event == "Process created: powershell.exe"


def test_audit_log_cleared_event():
    event = parse_windows_events(
        "data/raw/windows/security_events.csv"
    )[6]

    assert event.event_type == "1102"
    assert event.raw_event == "Audit log cleared: wevtutil.exe"


def test_parser_preserves_4732_target_and_member_sid(tmp_path):
    csv_file = tmp_path / "windows_4732.csv"

    csv_file.write_text(
        "timestamp,event_id,computer,username,src_ip,"
        "logon_type,process_name,message,target_sid,member_sid\n"
        "2026-07-16T10:00:00Z,4732,WIN-DC01,administrator,"
        "192.168.1.20,0,net.exe,Member added to local group,"
        "S-1-5-32-544,S-1-5-21-111-222-333-1105\n",
        encoding="utf-8",
    )

    events = parse_windows_events(str(csv_file))

    assert len(events) == 1

    event = events[0]

    assert event.event_type == "4732"
    assert event.target_sid == "S-1-5-32-544"
    assert event.member_sid == "S-1-5-21-111-222-333-1105"
    assert event.raw_event == (
        "Member added to local group: net.exe"
    )


def test_parser_preserves_4688_process_name(tmp_path):
    csv_file = tmp_path / "windows_4688.csv"

    csv_file.write_text(
        "timestamp,event_id,computer,username,src_ip,"
        "logon_type,process_name,message\n"
        "2026-07-16T10:00:00Z,4688,WIN-DC01,"
        "administrator,192.168.1.77,0,"
        "powershell.exe,Process created\n",
        encoding="utf-8",
    )

    events = parse_windows_events(str(csv_file))

    assert len(events) == 1

    event = events[0]

    assert event.event_type == "4688"
    assert event.process_name == "powershell.exe"
    assert event.raw_event == "Process created: powershell.exe"
