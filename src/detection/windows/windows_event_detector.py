from pathlib import PureWindowsPath

from src.models.threat_finding import ThreatFinding
from src.utils.event_utils import SecurityEvent
from src.utils.event_time import normalize_event_time
from src.correlation.mitre_enrichment import (
    enrich_finding_with_mitre,
)


def detect_windows_events(
    events: list[SecurityEvent],
    source_timezone: str | None = None,
) -> list[ThreatFinding]:
    findings = []

    for event in events:

        event_time = normalize_event_time(
            event.timestamp,
            source_timezone=source_timezone,
        )

        if event.event_type == "4625":
            finding = ThreatFinding(
                title="Windows Failed Logon Detected",
                severity="medium",
                description=(
                    f"Failed logon detected for user "
                    f"{event.username} from IP {event.src_ip}."
                ),
                source="Windows Event Detector",
                ip=event.src_ip,
                hostname=event.hostname,
                recommendation="Review failed logon activity.",
                first_seen=event_time,
                last_seen=event_time,
            )

            finding = enrich_finding_with_mitre(
                finding
            )
            findings.append(finding)

        elif event.event_type == "4720":
            findings.append(
                ThreatFinding(
                    title="Windows User Account Created",
                    severity="high",
                    description=(
                        f"New user account created: "
                        f"{event.username}."
                    ),
                    source="Windows Event Detector",
                    ip=event.src_ip,
                    hostname=event.hostname,
                    recommendation=(
                        "Verify whether the account creation "
                        "was authorized."
                    ),
                    first_seen=event_time,
                    last_seen=event_time,
                )
            )

        elif event.event_type == "4732":
            if event.target_sid != "S-1-5-32-544":
                continue

            findings.append(
                ThreatFinding(
                    title="User Added to Administrators Group",
                    severity="critical",
                    description=(
                        "A member was added to the built-in "
                        "Administrators group."
                    ),
                    source="Windows Event Detector",
                    ip=event.src_ip,
                    hostname=event.hostname,
                    recommendation=(
                        "Verify privileged group membership "
                        "changes immediately."
                    ),
                    first_seen=event_time,
                    last_seen=event_time,
                )
            )

        elif (
            event.event_type == "4688"
            and event.process_name is not None
            and PureWindowsPath(
                event.process_name.strip().strip('"')
            ).name.casefold() == "powershell.exe"
            ):
            findings.append(
                ThreatFinding(
                    title="PowerShell Process Creation Observed",
                    severity="low",
                    description=(
                        "PowerShell process creation was observed. "
                        "No malicious behavior is established by this event alone."
                    ),
                    source="Windows Event Detector",
                    ip=event.src_ip,
                    hostname=event.hostname,
                    recommendation=(
                        "Review PowerShell execution logs."
                    ),
                    first_seen=event_time,
                    last_seen=event_time,
                )
            )

        elif event.event_type == "1102":
            findings.append(
                ThreatFinding(
                    title="Windows Audit Log Cleared",
                    severity="critical",
                    description=(
                        f"Audit log was cleared by user "
                        f"{event.username}."
                    ),
                    source="Windows Event Detector",
                    ip=event.src_ip,
                    hostname=event.hostname,
                    recommendation=(
                        "Investigate possible defense evasion."
                    ),
                    first_seen=event_time,
                    last_seen=event_time,
                )
            )

    return findings
