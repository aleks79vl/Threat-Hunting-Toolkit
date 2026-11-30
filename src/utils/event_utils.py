from dataclasses import dataclass, asdict
import json


@dataclass
class SecurityEvent:
    timestamp: str
    source: str
    event_type: str
    severity: str = "low"
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    protocol: str = ""
    hostname: str = ""
    username: str = ""
    raw_event: str = ""
    observation_start: str | None = None
    observation_end: str | None = None
    observation_scope: str | None = None
    target_sid: str | None = None
    member_sid: str | None = None
    process_name: str | None = None


    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=4)
