from pathlib import Path

from src.detection.web.web_baseline_detector import (
    load_web_security_baseline,
)
from src.detection.web.web_infrastructure_pipeline import (
    run_web_infrastructure_detection_pipeline,
)
from src.parsers.apache_access_log_parser import (
    parse_apache_access_log,
    parse_apache_vhost_access_log,
)
from src.parsers.apache_error_log_parser import (
    parse_apache_error_log,
)
from src.parsers.api_gateway_log_parser import (
    parse_api_gateway_log,
)
from src.parsers.haproxy_log_parser import (
    parse_haproxy_http_log,
)
from src.parsers.nginx_error_log_parser import (
    parse_nginx_error_log,
)
from src.parsers.nginx_json_log_parser import (
    parse_nginx_json_log,
)
from src.parsers.waf_cdn_log_parser import (
    parse_waf_cdn_log,
)


WEB_DATA_DIR = Path("data/raw/web")
WEB_BASELINE_FILE = Path("config/web_security_baseline.json")


def test_web_infrastructure_fixture_pipeline():
    events = (
        parse_apache_access_log(
            WEB_DATA_DIR / "apache_access.log"
        )
        + parse_apache_vhost_access_log(
            WEB_DATA_DIR / "apache_vhost_access.log"
        )
        + parse_apache_error_log(
            WEB_DATA_DIR / "apache_error.log"
        )
        + parse_nginx_json_log(
            WEB_DATA_DIR / "nginx_access.jsonl"
        )
        + parse_nginx_error_log(
            WEB_DATA_DIR / "nginx_error.log"
        )
        + parse_api_gateway_log(
            WEB_DATA_DIR / "api_gateway_access.jsonl"
        )
        + parse_haproxy_http_log(
            WEB_DATA_DIR / "haproxy_http.log"
        )
        + parse_waf_cdn_log(
            WEB_DATA_DIR / "waf_cdn_events.jsonl"
        )
    )

    baseline = load_web_security_baseline(
        WEB_BASELINE_FILE
    )

    result = run_web_infrastructure_detection_pipeline(
        events,
        web_security_baseline=baseline,
    )

    assert result.event_statistics() == {
        "total_events": 30,
        "events_by_source": {
            "apache": 14,
            "apache_error": 3,
            "api_gateway": 3,
            "haproxy": 2,
            "nginx": 2,
            "nginx_error": 3,
            "waf_cdn": 3,
        },
    }

    finding_sources = {
        finding.source
        for finding in result.findings
    }

    assert {
        "Nginx Reverse Proxy Detector",
        "Nginx Upstream Error Detector",
        "HAProxy Load Balancer Detector",
    } <= finding_sources


def test_nginx_json_headers_trigger_header_manipulation_detection(tmp_path):
    log_file = tmp_path / "nginx_header_attack.jsonl"

    log_file.write_text(
        '{"time":"2026-10-21T10:00:00Z",'
        '"remote_addr":"192.0.2.10",'
        '"request_method":"GET",'
        '"request_uri":"/profile",'
        '"status":200,'
        '"host":"example.com",'
        '"request_headers":{"X-Original-URL":"/admin/users"}}\n',
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert "Potential Header-Based Route Override" in finding_titles


def test_nginx_json_headers_trigger_http_request_smuggling_detection(
    tmp_path,
):
    log_file = tmp_path / "nginx_smuggling.jsonl"

    log_file.write_text(
        '{"time":"2026-10-21T10:00:00Z",'
        '"remote_addr":"192.0.2.10",'
        '"request_method":"POST",'
        '"request_uri":"/submit",'
        '"status":200,'
        '"host":"example.com",'
        '"request_headers":{'
        '"Content-Length":"10",'
        '"Transfer-Encoding":"chunked"}}\n',
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert "Ambiguous HTTP Request Framing Detected" in finding_titles


def test_nginx_json_headers_trigger_cache_poisoning_detection(tmp_path):
    log_file = tmp_path / "nginx_cache_poisoning.jsonl"

    log_file.write_text(
        '{"time":"2026-10-21T10:00:00Z",'
        '"remote_addr":"192.0.2.10",'
        '"request_method":"GET",'
        '"request_uri":"/news",'
        '"status":200,'
        '"host":"api.example.com",'
        '"request_headers":{'
        '"X-Forwarded-Host":"attacker.example"},'
        '"response_headers":{'
        '"Cache-Control":"public, max-age=300"}}\n',
        encoding="utf-8",
    )


    events = parse_nginx_json_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Potential Web Cache Poisoning via Forwarded Host"
        in finding_titles
    )


def test_nginx_json_headers_trigger_backend_exposure_detection(tmp_path):
    log_file = tmp_path / "nginx_backend_exposure.jsonl"

    log_file.write_text(
        '{"time":"2026-10-21T10:00:00Z",'
        '"remote_addr":"192.0.2.10",'
        '"request_method":"GET",'
        '"request_uri":"/redirect",'
        '"status":302,'
        '"host":"api.example.com",'
        '"response_headers":{'
        '"Location":"http://10.0.0.5/internal"}}\n',
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Private Backend Address Exposed in Response"
        in finding_titles
    )


def test_nginx_json_safe_forwarded_host_does_not_trigger_cache_poisoning(
    tmp_path,
):
    log_file = tmp_path / "nginx_safe_cache.jsonl"

    log_file.write_text(
        '{"time":"2026-10-21T10:00:00Z",'
        '"remote_addr":"192.0.2.10",'
        '"request_method":"GET",'
        '"request_uri":"/news",'
        '"status":200,'
        '"host":"api.example.com",'
        '"request_headers":{'
        '"X-Forwarded-Host":"api.example.com"},'
        '"response_headers":{'
        '"Cache-Control":"public, max-age=300"}}\n',
        encoding="utf-8",
    )


    events = parse_nginx_json_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Potential Web Cache Poisoning via Forwarded Host"
        not in finding_titles
    )


def test_nginx_json_normal_content_length_does_not_trigger_smuggling(
    tmp_path,
):
    log_file = tmp_path / "nginx_normal_post.jsonl"

    log_file.write_text(
        '{"time":"2026-10-21T10:00:00Z",'
        '"remote_addr":"192.0.2.10",'
        '"request_method":"POST",'
        '"request_uri":"/submit",'
        '"status":200,'
        '"host":"example.com",'
        '"request_headers":{'
        '"Content-Length":"10",'
        '"Content-Type":"application/json"}}\n',
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert "Ambiguous HTTP Request Framing Detected" not in finding_titles


def test_nginx_json_normal_headers_do_not_trigger_header_manipulation(
    tmp_path,
):
    log_file = tmp_path / "nginx_normal_headers.jsonl"

    log_file.write_text(
        '{"time":"2026-10-21T10:00:00Z",'
        '"remote_addr":"192.0.2.10",'
        '"request_method":"GET",'
        '"request_uri":"/profile",'
        '"status":200,'
        '"host":"example.com",'
        '"request_headers":{'
        '"Accept":"application/json",'
        '"X-Request-ID":"request-123"}}\n',
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert "Potential Header-Based Route Override" not in finding_titles


def test_nginx_json_public_redirect_does_not_trigger_backend_exposure(
    tmp_path,
):
    log_file = tmp_path / "nginx_public_redirect.jsonl"

    log_file.write_text(
        '{"time":"2026-10-21T10:00:00Z",'
        '"remote_addr":"192.0.2.10",'
        '"request_method":"GET",'
        '"request_uri":"/redirect",'
        '"status":302,'
        '"host":"api.example.com",'
        '"response_headers":{'
        '"Location":"https://www.example.org/login"}}\n',
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Private Backend Address Exposed in Response"
        not in finding_titles
    )


def test_waf_cdn_json_headers_trigger_header_manipulation_detection(
    tmp_path,
):
    log_file = tmp_path / "waf_header_attack.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-21T10:00:00Z",'
        '"provider":"cloudflare",'
        '"client_ip":"192.0.2.10",'
        '"method":"GET",'
        '"path":"/profile",'
        '"status_code":200,'
        '"host":"api.example.com",'
        '"action":"allow",'
        '"request_headers":{'
        '"X-Original-URL":"/admin/users"}}\n',
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Potential Header-Based Route Override"
        in finding_titles
    )


def test_waf_cdn_json_headers_trigger_http_request_smuggling_detection(
    tmp_path,
):
    log_file = tmp_path / "waf_smuggling.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-21T10:00:00Z",'
        '"provider":"cloudflare",'
        '"client_ip":"192.0.2.10",'
        '"method":"POST",'
        '"path":"/submit",'
        '"status_code":200,'
        '"host":"api.example.com",'
        '"action":"allow",'
        '"request_headers":{'
        '"Content-Length":"10",'
        '"Transfer-Encoding":"chunked"}}\n',
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert "Ambiguous HTTP Request Framing Detected" in finding_titles


def test_waf_cdn_json_headers_trigger_cache_poisoning_detection(
    tmp_path,
):
    log_file = tmp_path / "waf_cache_poisoning.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-21T10:00:00Z",'
        '"provider":"cloudflare",'
        '"client_ip":"192.0.2.10",'
        '"method":"GET",'
        '"path":"/news",'
        '"status_code":200,'
        '"host":"api.example.com",'
        '"action":"allow",'
        '"request_headers":{'
        '"X-Forwarded-Host":"attacker.example"},'
        '"response_headers":{'
        '"Cache-Control":"public, max-age=300"}}\n',
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Potential Web Cache Poisoning via Forwarded Host"
        in finding_titles
    )


def test_waf_cdn_json_headers_trigger_backend_exposure_detection(
    tmp_path,
):
    log_file = tmp_path / "waf_backend_exposure.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-21T10:00:00Z",'
        '"provider":"cloudflare",'
        '"client_ip":"192.0.2.10",'
        '"method":"GET",'
        '"path":"/redirect",'
        '"status_code":302,'
        '"host":"api.example.com",'
        '"action":"allow",'
        '"response_headers":{'
        '"Location":"http://10.0.0.5/internal"}}\n',
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Private Backend Address Exposed in Response"
        in finding_titles
    )


def test_waf_cdn_json_safe_forwarded_host_does_not_trigger_cache_poisoning(
    tmp_path,
):
    log_file = tmp_path / "waf_safe_cache.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-21T10:00:00Z",'
        '"provider":"cloudflare",'
        '"client_ip":"192.0.2.10",'
        '"method":"GET",'
        '"path":"/news",'
        '"status_code":200,'
        '"host":"api.example.com",'
        '"action":"allow",'
        '"request_headers":{'
        '"X-Forwarded-Host":"api.example.com"},'
        '"response_headers":{'
        '"Cache-Control":"public, max-age=300"}}\n',
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Potential Web Cache Poisoning via Forwarded Host"
        not in finding_titles
    )


def test_waf_cdn_json_normal_content_length_does_not_trigger_smuggling(
    tmp_path,
):
    log_file = tmp_path / "waf_normal_post.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-21T10:00:00Z",'
        '"provider":"cloudflare",'
        '"client_ip":"192.0.2.10",'
        '"method":"POST",'
        '"path":"/submit",'
        '"status_code":200,'
        '"host":"api.example.com",'
        '"action":"allow",'
        '"request_headers":{'
        '"Content-Length":"10",'
        '"Content-Type":"application/json"}}\n',
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert "Ambiguous HTTP Request Framing Detected" not in finding_titles


def test_waf_cdn_json_normal_headers_do_not_trigger_header_manipulation(
    tmp_path,
):
    log_file = tmp_path / "waf_normal_headers.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-21T10:00:00Z",'
        '"provider":"cloudflare",'
        '"client_ip":"192.0.2.10",'
        '"method":"GET",'
        '"path":"/profile",'
        '"status_code":200,'
        '"host":"api.example.com",'
        '"action":"allow",'
        '"request_headers":{'
        '"Accept":"application/json",'
        '"X-Request-ID":"request-123"}}\n',
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert "Potential Header-Based Route Override" not in finding_titles


def test_waf_cdn_json_public_redirect_does_not_trigger_backend_exposure(
    tmp_path,
):
    log_file = tmp_path / "waf_public_redirect.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-21T10:00:00Z",'
        '"provider":"cloudflare",'
        '"client_ip":"192.0.2.10",'
        '"method":"GET",'
        '"path":"/redirect",'
        '"status_code":302,'
        '"host":"api.example.com",'
        '"action":"allow",'
        '"response_headers":{'
        '"Location":"https://www.example.org/login"}}\n',
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(log_file)
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Private Backend Address Exposed in Response"
        not in finding_titles
    )


def test_api_gateway_json_headers_trigger_header_manipulation_detection(
    tmp_path,
):
    log_file = tmp_path / "api_gateway_header_attack.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-22T10:00:00Z",'
        '"client_ip":"192.0.2.10",'
        '"http_method":"GET",'
        '"path":"/profile",'
        '"status":200,'
        '"host":"api.example.com",'
        '"request_headers":{'
        '"X-Original-URL":"/admin/users"}}\n',
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert "Potential Header-Based Route Override" in finding_titles


def test_api_gateway_json_headers_trigger_http_request_smuggling_detection(
    tmp_path,
):
    log_file = tmp_path / "api_gateway_smuggling.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-22T10:00:00Z",'
        '"client_ip":"192.0.2.10",'
        '"http_method":"POST",'
        '"path":"/submit",'
        '"status":200,'
        '"host":"api.example.com",'
        '"request_headers":{'
        '"Content-Length":"10",'
        '"Transfer-Encoding":"chunked"}}\n',
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert "Ambiguous HTTP Request Framing Detected" in finding_titles


def test_api_gateway_json_headers_trigger_cache_poisoning_detection(
    tmp_path,
):
    log_file = tmp_path / "api_gateway_cache_poisoning.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-22T10:00:00Z",'
        '"client_ip":"192.0.2.10",'
        '"http_method":"GET",'
        '"path":"/news",'
        '"status":200,'
        '"host":"api.example.com",'
        '"request_headers":{'
        '"X-Forwarded-Host":"attacker.example"},'
        '"response_headers":{'
        '"Cache-Control":"public, max-age=300"}}\n',
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Potential Web Cache Poisoning via Forwarded Host"
        in finding_titles
    )


def test_api_gateway_json_headers_trigger_backend_exposure_detection(
    tmp_path,
):
    log_file = tmp_path / "api_gateway_backend_exposure.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-22T10:00:00Z",'
        '"client_ip":"192.0.2.10",'
        '"http_method":"GET",'
        '"path":"/redirect",'
        '"status":302,'
        '"host":"api.example.com",'
        '"response_headers":{'
        '"Location":"http://10.0.0.5/internal"}}\n',
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Private Backend Address Exposed in Response"
        in finding_titles
    )


def test_api_gateway_json_safe_forwarded_host_does_not_trigger_cache_poisoning(
    tmp_path,
):
    log_file = tmp_path / "api_gateway_safe_cache.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-22T10:00:00Z",'
        '"client_ip":"192.0.2.10",'
        '"http_method":"GET",'
        '"path":"/news",'
        '"status":200,'
        '"host":"api.example.com",'
        '"request_headers":{'
        '"X-Forwarded-Host":"api.example.com"},'
        '"response_headers":{'
        '"Cache-Control":"public, max-age=300"}}\n',
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Potential Web Cache Poisoning via Forwarded Host"
        not in finding_titles
    )


def test_api_gateway_json_normal_content_length_does_not_trigger_smuggling(
    tmp_path,
):
    log_file = tmp_path / "api_gateway_normal_post.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-22T10:00:00Z",'
        '"client_ip":"192.0.2.10",'
        '"http_method":"POST",'
        '"path":"/submit",'
        '"status":200,'
        '"host":"api.example.com",'
        '"request_headers":{'
        '"Content-Length":"10",'
        '"Content-Type":"application/json"}}\n',
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert "Ambiguous HTTP Request Framing Detected" not in finding_titles


def test_api_gateway_json_normal_headers_do_not_trigger_header_manipulation(
    tmp_path,
):
    log_file = tmp_path / "api_gateway_normal_headers.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-22T10:00:00Z",'
        '"client_ip":"192.0.2.10",'
        '"http_method":"GET",'
        '"path":"/profile",'
        '"status":200,'
        '"host":"api.example.com",'
        '"request_headers":{'
        '"Accept":"application/json",'
        '"X-Request-ID":"req-12345"}}\n',
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert "Potential Header-Based Route Override" not in finding_titles


def test_api_gateway_json_public_redirect_does_not_trigger_backend_exposure(
    tmp_path,
):
    log_file = tmp_path / "api_gateway_safe_redirect.jsonl"

    log_file.write_text(
        '{"timestamp":"2026-10-22T10:00:00Z",'
        '"client_ip":"192.0.2.10",'
        '"http_method":"GET",'
        '"path":"/redirect",'
        '"status":302,'
        '"host":"api.example.com",'
        '"response_headers":{'
        '"Location":"https://www.example.com/login"}}\n',
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))
    result = run_web_infrastructure_detection_pipeline(events)

    finding_titles = {
        finding.title
        for finding in result.findings
    }

    assert (
        "Private Backend Address Exposed in Response"
        not in finding_titles
    )


def test_api_gateway_raw_logs_trigger_brute_force_detection(tmp_path):
    import json

    log_file = tmp_path / "api_gateway_brute_force.jsonl"

    records = [
        {
            "timestamp": f"2026-10-22T10:00:{index:02d}Z",
            "client_ip": "192.0.2.10",
            "http_method": "POST",
            "path": "/v1/login",
            "status": 401,
            "host": "api.example.com",
            "auth_status": "failure",
            "principal_id": "account-1001",
        }
        for index in range(5)
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))

    assert len(events) == 5
    assert all(event.source == "api_gateway" for event in events)
    assert all(
        event.metadata["auth_status"] == "failure"
        for event in events
    )
    assert all(
        event.metadata["principal_id"] == "account-1001"
        for event in events
    )

    result = run_web_infrastructure_detection_pipeline(events)

    brute_force_findings = [
        finding
        for finding in result.findings
        if finding.title == "Potential API Brute Force Attack"
    ]

    assert len(brute_force_findings) == 1
    assert (
        brute_force_findings[0].source
        == "API Authentication Attack Detector"
    )
    assert brute_force_findings[0].ip == "192.0.2.10"

    assert not any(
        finding.title == "Potential API Credential Stuffing Attack"
        for finding in result.findings
    )


def test_api_gateway_raw_logs_trigger_credential_stuffing_detection(
    tmp_path,
):
    import json

    log_file = tmp_path / "api_gateway_credential_stuffing.jsonl"

    records = [
        {
            "timestamp": f"2026-10-22T10:00:{index:02d}Z",
            "client_ip": "192.0.2.10",
            "http_method": "POST",
            "path": "/v1/login",
            "status": 401,
            "host": "api.example.com",
            "auth_status": "failure",
            "principal_id": f"account-{index + 1:04d}",
        }
        for index in range(3)
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))

    assert len(events) == 3
    assert all(event.source == "api_gateway" for event in events)
    assert all(
        event.metadata["auth_status"] == "failure"
        for event in events
    )
    assert {
        event.metadata["principal_id"]
        for event in events
    } == {
        "account-0001",
        "account-0002",
        "account-0003",
    }

    result = run_web_infrastructure_detection_pipeline(events)

    stuffing_findings = [
        finding
        for finding in result.findings
        if finding.title == "Potential API Credential Stuffing Attack"
    ]

    assert len(stuffing_findings) == 1
    assert (
        stuffing_findings[0].source
        == "API Authentication Attack Detector"
    )
    assert stuffing_findings[0].ip == "192.0.2.10"

    assert not any(
        finding.title == "Potential API Brute Force Attack"
        for finding in result.findings
    )


def test_api_gateway_raw_logs_trigger_session_abuse_detection(tmp_path):
    import json

    log_file = tmp_path / "api_gateway_session_abuse.jsonl"
    session_hash = "sha256:" + "b" * 64

    records = [
        {
            "timestamp": f"2026-10-22T10:00:{index:02d}Z",
            "client_ip": client_ip,
            "http_method": "GET",
            "path": "/v1/profile",
            "status": 200,
            "host": "api.example.com",
            "auth_status": "success",
            "session_id_hash": session_hash,
        }
        for index, client_ip in enumerate(
            ["192.0.2.10", "192.0.2.11"]
        )
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))

    assert len(events) == 2
    assert all(event.source == "api_gateway" for event in events)

    assert {
        event.client_ip for event in events
    } == {"192.0.2.10", "192.0.2.11"}

    assert all(
        event.metadata["session_id_hash"] == session_hash
        for event in events
    )

    result = run_web_infrastructure_detection_pipeline(events)

    session_findings = [
        finding
        for finding in result.findings
        if finding.title == "Potential API Session Abuse"
    ]

    assert len(session_findings) == 1

    finding = session_findings[0]

    assert finding.source == "API Session Abuse Detector"
    assert finding.ip == "192.0.2.10"
    assert finding.ioc_value == session_hash

    assert not any(
        finding.title == "Potential Rate Limit Bypass"
        for finding in result.findings
    )


def test_api_gateway_raw_logs_trigger_rate_limit_bypass_with_fingerprint(
    tmp_path,
):
    import json

    log_file = tmp_path / "api_gateway_rate_limit_bypass.jsonl"
    raw_api_key_id = "synthetic-api-key-id-001"

    records = [
        {
            "timestamp": f"2026-10-22T10:00:{index:02d}Z",
            "client_ip": client_ip,
            "http_method": "GET",
            "path": "/v1/profile",
            "status": 200,
            "host": "api.example.com",
            "api_key_id": raw_api_key_id,
        }
        for index, client_ip in enumerate(
            ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
        )
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))

    assert len(events) == 3
    assert all(event.source == "api_gateway" for event in events)

    assert len({event.client_ip for event in events}) == 3

    fingerprints = {
        event.metadata["api_key_id"]
        for event in events
    }

    assert len(fingerprints) == 1

    fingerprint = next(iter(fingerprints))

    assert fingerprint.startswith("hmac-sha256:")
    assert raw_api_key_id not in fingerprint

    result = run_web_infrastructure_detection_pipeline(events)

    rate_limit_findings = [
        finding
        for finding in result.findings
        if finding.title == "Potential Rate Limit Bypass"
    ]

    assert len(rate_limit_findings) == 1

    finding = rate_limit_findings[0]

    assert finding.source == "Load Balancer Rate Limit Detector"
    assert finding.ioc_value == f"api_key:{fingerprint}"
    assert raw_api_key_id not in finding.ioc_value

    assert not any(
        finding.title == "Potential API Session Abuse"
        for finding in result.findings
    )


def test_api_gateway_raw_logs_detect_denied_admin_access(tmp_path):
    import json

    log_file = tmp_path / "api_gateway_admin_access.jsonl"

    records = [
        {
            "timestamp": "2026-10-22T10:00:00Z",
            "client_ip": "192.0.2.10",
            "http_method": "GET",
            "path": "/v1/admin/users",
            "status": 403,
            "host": "api.example.com",
            "principal_id": "account-1001",
        },
        {
            "timestamp": "2026-10-22T10:00:01Z",
            "client_ip": "192.0.2.11",
            "http_method": "GET",
            "path": "/v1/profile",
            "status": 403,
            "host": "api.example.com",
            "principal_id": "account-1002",
        },
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))

    assert len(events) == 2
    assert all(event.source == "api_gateway" for event in events)
    assert [event.path for event in events] == [
        "/v1/admin/users",
        "/v1/profile",
    ]
    assert all(event.status_code == 403 for event in events)

    result = run_web_infrastructure_detection_pipeline(events)

    admin_findings = [
        finding
        for finding in result.findings
        if finding.title == "Unauthorized API Admin Endpoint Access"
    ]

    assert len(admin_findings) == 1

    finding = admin_findings[0]

    assert finding.source == "API Admin Endpoint Detector"
    assert finding.ip == "192.0.2.10"
    assert finding.severity == "medium"


def test_api_gateway_raw_logs_detect_high_request_volume(tmp_path):
    import json

    log_file = tmp_path / "api_gateway_high_volume.jsonl"

    records = [
        {
            "timestamp": "2026-10-22T10:00:00Z",
            "client_ip": "192.0.2.10",
            "http_method": "GET",
            "path": f"/v1/search?q=item-{index}",
            "route_template": "/v1/search",
            "status": 200,
            "host": "api.example.com",
            "response_latency_ms": 25.0,
        }
        for index in range(100)
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))

    assert len(events) == 100
    assert all(event.source == "api_gateway" for event in events)
    assert all(event.client_ip == "192.0.2.10" for event in events)
    assert all(
        event.metadata["route_template"] == "/v1/search"
        for event in events
    )
    assert all(event.response_time_ms == 25.0 for event in events)

    below_threshold = run_web_infrastructure_detection_pipeline(
        events[:99]
    )

    assert not any(
        finding.title == "High API Request Volume Detected"
        for finding in below_threshold.findings
    )

    result = run_web_infrastructure_detection_pipeline(events)

    volume_findings = [
        finding
        for finding in result.findings
        if finding.title == "High API Request Volume Detected"
    ]

    assert len(volume_findings) == 1

    finding = volume_findings[0]

    assert finding.source == "API Resource Consumption Detector"
    assert finding.ip == "192.0.2.10"
    assert finding.severity == "medium"

    assert not any(
        finding.title == "Slow API Route Under Repeated Use"
        for finding in result.findings
    )


def test_api_gateway_raw_logs_detect_slow_api_route(tmp_path):
    import json

    log_file = tmp_path / "api_gateway_slow_route.jsonl"

    records = []

    for index, latency in enumerate([1400.0, 1500.0, 1600.0]):
        records.append({
            "timestamp": f"2026-10-22T10:00:{index:02d}Z",
            "client_ip": "192.0.2.10",
            "http_method": "GET",
            "path": "/v1/reports/export?id=123",
            "route_template": "/v1/reports/export",
            "status": 200,
            "host": "api.example.com",
            "response_latency_ms": latency,
        })

    for index, latency in enumerate([25.0, 35.0], start=3):
        records.append({
            "timestamp": f"2026-10-22T10:00:{index:02d}Z",
            "client_ip": "192.0.2.10",
            "http_method": "GET",
            "path": "/v1/profile",
            "route_template": "/v1/profile",
            "status": 200,
            "host": "api.example.com",
            "response_latency_ms": latency,
        })

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))

    assert len(events) == 5
    assert all(event.source == "api_gateway" for event in events)

    slow_events = [
        event for event in events
        if event.metadata["route_template"] == "/v1/reports/export"
    ]
    fast_events = [
        event for event in events
        if event.metadata["route_template"] == "/v1/profile"
    ]

    assert len(slow_events) == 3
    assert len(fast_events) == 2

    assert [
        event.response_time_ms for event in slow_events
    ] == [1400.0, 1500.0, 1600.0]

    fast_result = run_web_infrastructure_detection_pipeline(
        fast_events
    )

    assert not any(
        finding.title == "Slow API Route Under Repeated Use"
        for finding in fast_result.findings
    )

    result = run_web_infrastructure_detection_pipeline(events)

    slow_findings = [
        finding
        for finding in result.findings
        if finding.title == "Slow API Route Under Repeated Use"
    ]

    assert len(slow_findings) == 1
    assert (
        slow_findings[0].source
        == "API Resource Consumption Detector"
    )
    assert slow_findings[0].ip == "192.0.2.10"

    assert not any(
        finding.title == "High API Request Volume Detected"
        for finding in result.findings
    )


def test_api_gateway_raw_logs_detect_api_scraping(tmp_path):
    import json

    log_file = tmp_path / "api_gateway_scraping.jsonl"

    records = [
        {
            "timestamp": f"2026-10-22T10:00:{index:02d}Z",
            "client_ip": "192.0.2.10",
            "http_method": "GET",
            "path": f"/v1/catalog/{index % 10}",
            "route_template": f"/v1/catalog/{index % 10}",
            "status": 200,
            "host": "api.example.com",
            "user_agent": "Mozilla/5.0",
            "response_latency_ms": 20.0,
        }
        for index in range(50)
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))

    assert len(events) == 50
    assert all(event.source == "api_gateway" for event in events)
    assert all(event.client_ip == "192.0.2.10" for event in events)

    routes = {
        event.metadata["route_template"]
        for event in events
    }
    assert len(routes) == 10
    assert all(event.user_agent == "Mozilla/5.0" for event in events)

    below_threshold = run_web_infrastructure_detection_pipeline(
        events[:49]
    )

    assert not any(
        finding.title == "Potential API Scraping Activity"
        for finding in below_threshold.findings
    )

    result = run_web_infrastructure_detection_pipeline(events)

    scraping_findings = [
        finding
        for finding in result.findings
        if finding.title == "Potential API Scraping Activity"
    ]

    assert len(scraping_findings) == 1
    assert (
        scraping_findings[0].source
        == "API Bot and Scraping Detector"
    )
    assert scraping_findings[0].ip == "192.0.2.10"

    assert not any(
        finding.title == "Automated API Client Activity Detected"
        for finding in result.findings
    )

    assert not any(
        finding.title == "High API Request Volume Detected"
        for finding in result.findings
    )


def test_api_gateway_raw_logs_detect_automated_client_activity(
    tmp_path,
):
    import json

    log_file = tmp_path / "api_gateway_automated_client.jsonl"

    records = [
        {
            "timestamp": f"2026-10-22T10:00:{index:02d}Z",
            "client_ip": "192.0.2.10",
            "http_method": "GET",
            "path": "/v1/status",
            "route_template": "/v1/status",
            "status": 200,
            "host": "api.example.com",
            "user_agent": "curl/8.7.1",
            "response_latency_ms": 20.0,
        }
        for index in range(20)
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_api_gateway_log(str(log_file))

    assert len(events) == 20
    assert all(event.source == "api_gateway" for event in events)
    assert all(event.client_ip == "192.0.2.10" for event in events)
    assert all(event.user_agent == "curl/8.7.1" for event in events)

    below_threshold = run_web_infrastructure_detection_pipeline(
        events[:19]
    )

    assert not any(
        finding.title == "Automated API Client Activity Detected"
        for finding in below_threshold.findings
    )

    result = run_web_infrastructure_detection_pipeline(events)

    automated_findings = [
        finding
        for finding in result.findings
        if finding.title == "Automated API Client Activity Detected"
    ]

    assert len(automated_findings) == 1

    finding = automated_findings[0]

    assert finding.source == "API Bot and Scraping Detector"
    assert finding.ip == "192.0.2.10"
    assert finding.severity == "medium"

    assert not any(
        finding.title in {
            "Potential API Scraping Activity",
            "High API Request Volume Detected",
        }
        for finding in result.findings
    )


def test_nginx_raw_logs_detect_excessive_trusted_proxy_chain(tmp_path):
    import json

    from src.detection.web.reverse_proxy_policy import ReverseProxyPolicy

    log_file = tmp_path / "nginx_proxy_chain.jsonl"

    records = [
        {
            "time": "2026-10-23T10:00:00Z",
            "remote_addr": "10.0.0.5",
            "request_method": "GET",
            "request_uri": "/v1/users",
            "status": 200,
            "host": "api.example.com",
            "http_x_forwarded_for": (
                "198.51.100.10, 198.51.100.11, 198.51.100.12"
            ),
        },
        {
            "time": "2026-10-23T10:00:01Z",
            "remote_addr": "10.0.0.5",
            "request_method": "GET",
            "request_uri": "/v1/profile",
            "status": 200,
            "host": "api.example.com",
            "http_x_forwarded_for": (
                "198.51.100.10, 198.51.100.11"
            ),
        },
        {
            "time": "2026-10-23T10:00:02Z",
            "remote_addr": "203.0.113.44",
            "request_method": "GET",
            "request_uri": "/v1/status",
            "status": 200,
            "host": "api.example.com",
            "http_x_forwarded_for": (
                "198.51.100.10, 198.51.100.11, 198.51.100.12"
            ),
        },
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)

    assert len(events) == 3
    assert all(event.source == "nginx" for event in events)

    assert [len(event.forwarded_for) for event in events] == [
        3, 2, 3
    ]

    assert events[0].forwarded_for == [
        "198.51.100.10",
        "198.51.100.11",
        "198.51.100.12",
    ]

    policy = ReverseProxyPolicy(
        trusted_proxy_networks=["10.0.0.5/32"],
        max_proxy_chain_length=2,
    )

    result = run_web_infrastructure_detection_pipeline(
        events,
        reverse_proxy_policy=policy,
    )

    chain_findings = [
        finding
        for finding in result.findings
        if finding.title == "Excessive Reverse Proxy Chain Length"
    ]

    assert len(chain_findings) == 1
    assert chain_findings[0].source == "Reverse Proxy Chain Detector"
    assert chain_findings[0].ip == "10.0.0.5"
    assert chain_findings[0].severity == "medium"

    negative_result = run_web_infrastructure_detection_pipeline(
        events[1:],
        reverse_proxy_policy=policy,
    )

    assert not any(
        finding.title == "Excessive Reverse Proxy Chain Length"
        for finding in negative_result.findings
    )


def test_nginx_raw_logs_detect_invalid_trusted_proxy_chain_address(
    tmp_path,
):
    import json

    from src.detection.web.reverse_proxy_policy import ReverseProxyPolicy

    log_file = tmp_path / "nginx_invalid_proxy_chain.jsonl"

    records = [
        {
            "time": "2026-10-23T10:00:00Z",
            "remote_addr": "10.0.0.5",
            "request_method": "GET",
            "request_uri": "/v1/users",
            "status": 200,
            "host": "api.example.com",
            "http_x_forwarded_for": "198.51.100.10, unknown",
        },
        {
            "time": "2026-10-23T10:00:01Z",
            "remote_addr": "203.0.113.44",
            "request_method": "GET",
            "request_uri": "/v1/profile",
            "status": 200,
            "host": "api.example.com",
            "http_x_forwarded_for": "198.51.100.10, unknown",
        },
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)

    assert len(events) == 2
    assert all(event.source == "nginx" for event in events)

    assert all(
        event.forwarded_for == ["198.51.100.10", "unknown"]
        for event in events
    )

    policy = ReverseProxyPolicy(
        trusted_proxy_networks=["10.0.0.5/32"],
        max_proxy_chain_length=3,
    )

    result = run_web_infrastructure_detection_pipeline(
        events,
        reverse_proxy_policy=policy,
    )

    invalid_findings = [
        finding
        for finding in result.findings
        if finding.title == "Invalid Address in X-Forwarded-For Chain"
    ]

    assert len(invalid_findings) == 1

    finding = invalid_findings[0]

    assert finding.source == "Reverse Proxy Chain Detector"
    assert finding.ip == "10.0.0.5"
    assert finding.severity == "medium"

    untrusted_result = run_web_infrastructure_detection_pipeline(
        events[1:],
        reverse_proxy_policy=policy,
    )

    assert not any(
        finding.title == "Invalid Address in X-Forwarded-For Chain"
        for finding in untrusted_result.findings
    )


def test_nginx_raw_logs_detect_http_method_abuse(tmp_path):
    import json

    log_file = tmp_path / "nginx_http_methods.jsonl"

    cases = [
        ("TRACE", "192.0.2.10"),
        ("DELETE", "192.0.2.11"),
        ("GET", "192.0.2.12"),
    ]

    records = [
        {
            "time": f"2026-10-23T10:00:{index:02d}Z",
            "remote_addr": client_ip,
            "request_method": method,
            "request_uri": "/v1/resources",
            "status": 200,
            "host": "api.example.com",
        }
        for index, (method, client_ip) in enumerate(cases)
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)

    assert len(events) == 3
    assert all(event.source == "nginx" for event in events)
    assert [event.method for event in events] == [
        "TRACE",
        "DELETE",
        "GET",
    ]

    result = run_web_infrastructure_detection_pipeline(events)

    method_findings = [
        finding
        for finding in result.findings
        if finding.source == "Nginx HTTP Method Detector"
    ]

    assert len(method_findings) == 2

    assert {
        (finding.title, finding.severity, finding.ip)
        for finding in method_findings
    } == {
        (
            "High-Risk HTTP Method Detected",
            "high",
            "192.0.2.10",
        ),
        (
            "Potential HTTP Method Abuse Detected",
            "medium",
            "192.0.2.11",
        ),
    }


def test_nginx_raw_logs_detect_unexpected_http_method(tmp_path):
    import json

    log_file = tmp_path / "nginx_unexpected_method.jsonl"

    methods = ["BREW", "HEAD", "OPTIONS", "POST"]

    records = [
        {
            "time": f"2026-10-23T10:00:{index:02d}Z",
            "remote_addr": f"192.0.2.{10 + index}",
            "request_method": method,
            "request_uri": "/v1/status",
            "status": 200,
            "host": "api.example.com",
        }
        for index, method in enumerate(methods)
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)

    assert len(events) == 4
    assert all(event.source == "nginx" for event in events)
    assert [event.method for event in events] == methods

    result = run_web_infrastructure_detection_pipeline(events)

    method_findings = [
        finding
        for finding in result.findings
        if finding.source == "Nginx HTTP Method Detector"
    ]

    assert len(method_findings) == 1

    finding = method_findings[0]

    assert finding.title == "Unexpected HTTP Method Detected"
    assert finding.severity == "medium"
    assert finding.ip == "192.0.2.10"


def test_nginx_raw_logs_detect_directory_traversal(tmp_path):
    import json

    log_file = tmp_path / "nginx_directory_traversal.jsonl"

    cases = [
        ("/../../etc/passwd", "192.0.2.10"),
        (
            "/%252e%252e%252fetc%252fpasswd",
            "192.0.2.11",
        ),
        ("/assets/images/logo.png", "192.0.2.12"),
    ]

    records = [
        {
            "time": f"2026-10-23T10:00:{index:02d}Z",
            "remote_addr": client_ip,
            "request_method": "GET",
            "request_uri": path,
            "status": 200,
            "host": "api.example.com",
        }
        for index, (path, client_ip) in enumerate(cases)
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)

    assert len(events) == 3
    assert all(event.source == "nginx" for event in events)

    assert {
        event.client_ip for event in events
    } == {
        "192.0.2.10",
        "192.0.2.11",
        "192.0.2.12",
    }

    result = run_web_infrastructure_detection_pipeline(events)

    traversal_findings = [
        finding
        for finding in result.findings
        if finding.source == "Nginx Directory Traversal Detector"
    ]

    assert len(traversal_findings) == 2

    assert {
        (finding.title, finding.severity, finding.ip)
        for finding in traversal_findings
    } == {
        (
            "Nginx Directory Traversal Attempt Detected",
            "high",
            "192.0.2.10",
        ),
        (
            "Nginx Directory Traversal Attempt Detected",
            "high",
            "192.0.2.11",
        ),
    }


def test_nginx_raw_logs_detect_upload_abuse(tmp_path):
    import json

    log_file = tmp_path / "nginx_upload_abuse.jsonl"

    cases = [
        ("POST", "/uploads/profile.phtml", "192.0.2.10"),
        ("PUT", "/file-upload/agent.sh", "192.0.2.11"),
        ("POST", "/uploads/avatar.png", "192.0.2.12"),
        ("GET", "/uploads/agent.exe", "192.0.2.13"),
        ("POST", "/application/agent.sh", "192.0.2.14"),
    ]

    records = [
        {
            "time": f"2026-10-23T10:00:{index:02d}Z",
            "remote_addr": client_ip,
            "request_method": method,
            "request_uri": path,
            "status": 201 if method in {"POST", "PUT"} else 200,
            "host": "api.example.com",
        }
        for index, (method, path, client_ip) in enumerate(cases)
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)

    assert len(events) == 5
    assert all(event.source == "nginx" for event in events)

    assert [
        (event.method, event.path, event.client_ip)
        for event in events
    ] == cases

    result = run_web_infrastructure_detection_pipeline(events)

    upload_findings = [
        finding
        for finding in result.findings
        if finding.source == "Nginx Upload Abuse Detector"
    ]

    assert len(upload_findings) == 2

    assert {
        (finding.title, finding.severity, finding.ip)
        for finding in upload_findings
    } == {
        (
            "Potential Malicious File Upload Detected",
            "high",
            "192.0.2.10",
        ),
        (
            "Potential Malicious File Upload Detected",
            "high",
            "192.0.2.11",
        ),
    }


def test_nginx_raw_logs_detect_php_attack_indicators(tmp_path):
    import json

    log_file = tmp_path / "nginx_php_attacks.jsonl"

    cases = [
        (
            "/config.php.bak",
            "192.0.2.10",
        ),
        (
            "/index.php?auto_prepend_file=php://input",
            "192.0.2.11",
        ),
        (
            "/application/login.php",
            "192.0.2.12",
        ),
    ]

    records = [
        {
            "time": f"2026-10-23T10:00:{index:02d}Z",
            "remote_addr": client_ip,
            "request_method": "GET",
            "request_uri": path,
            "status": 404 if index < 2 else 200,
            "host": "api.example.com",
        }
        for index, (path, client_ip) in enumerate(cases)
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)

    assert len(events) == 3
    assert all(event.source == "nginx" for event in events)

    assert [
        (event.path, event.client_ip)
        for event in events
    ] == cases

    result = run_web_infrastructure_detection_pipeline(events)

    php_findings = [
        finding
        for finding in result.findings
        if finding.source == "Nginx PHP Attack Detector"
    ]

    assert len(php_findings) == 2

    assert {
        (finding.title, finding.severity, finding.ip)
        for finding in php_findings
    } == {
        (
            "Potential PHP Source Disclosure Attempt",
            "high",
            "192.0.2.10",
        ),
        (
            "Potential PHP Runtime Abuse Attempt",
            "high",
            "192.0.2.11",
        ),
    }


def test_nginx_raw_logs_detect_load_balancer_traffic_imbalance(
    tmp_path,
):
    import json

    for primary_count, expected_finding in [
        (16, True),
        (15, False),
    ]:
        secondary_count = 20 - primary_count

        backends = (
            ["10.0.1.10:8080"] * primary_count
            + ["10.0.1.11:8080"] * secondary_count
        )

        records = [
            {
                "time": f"2026-10-23T10:00:{index:02d}Z",
                "remote_addr": "192.0.2.10",
                "request_method": "GET",
                "request_uri": "/v1/products",
                "status": 200,
                "host": "api.example.com",
                "upstream": "api_backend",
                "upstream_addr": backend,
                "upstream_status": 200,
            }
            for index, backend in enumerate(backends)
        ]

        log_file = tmp_path / f"nginx_lb_{primary_count}.jsonl"

        log_file.write_text(
            "".join(
                json.dumps(record) + "\n"
                for record in records
            ),
            encoding="utf-8",
        )

        events = parse_nginx_json_log(log_file)

        assert len(events) == 20
        assert all(event.source == "nginx" for event in events)
        assert [event.backend for event in events] == backends
        assert all(event.upstream_status == 200 for event in events)

        result = run_web_infrastructure_detection_pipeline(events)

        lb_findings = [
            finding
            for finding in result.findings
            if finding.source == "Nginx Load Balancer Detector"
        ]

        if expected_finding:
            assert len(lb_findings) == 1
            assert (
                lb_findings[0].title
                == "Nginx Load Balancer Traffic Imbalance"
            )
            assert lb_findings[0].severity == "medium"

            below_threshold = run_web_infrastructure_detection_pipeline(
                events[:19]
            )

            assert not any(
                finding.source == "Nginx Load Balancer Detector"
                for finding in below_threshold.findings
            )
        else:
            assert lb_findings == []


def test_nginx_raw_logs_detect_elevated_backend_error_rate(
    tmp_path,
):
    import json

    scenarios = [
        ("above_threshold", [502, 503, 504, 200, 200], True),
        ("at_threshold", [502, 503, 504, 200, 200, 200], True),
        ("below_threshold", [502, 503, 200, 200, 200], False),
        ("too_few_requests", [502, 503, 504, 200], False),
    ]

    for name, statuses, expected_finding in scenarios:
        log_file = tmp_path / f"nginx_backend_{name}.jsonl"

        records = [
            {
                "time": f"2026-10-23T10:00:{index:02d}Z",
                "remote_addr": "192.0.2.10",
                "request_method": "GET",
                "request_uri": "/v1/products",
                "status": status,
                "host": "api.example.com",
                "upstream": "api_backend",
                "upstream_addr": "10.0.1.10:8080",
                "upstream_status": status,
            }
            for index, status in enumerate(statuses)
        ]

        log_file.write_text(
            "".join(
                json.dumps(record) + "\n"
                for record in records
            ),
            encoding="utf-8",
        )

        events = parse_nginx_json_log(log_file)

        assert len(events) == len(statuses)
        assert all(event.source == "nginx" for event in events)
        assert all(
            event.backend == "10.0.1.10:8080"
            for event in events
        )
        assert [
            event.upstream_status for event in events
        ] == statuses

        result = run_web_infrastructure_detection_pipeline(events)

        lb_findings = [
            finding
            for finding in result.findings
            if finding.source == "Nginx Load Balancer Detector"
        ]

        if expected_finding:
            assert len(lb_findings) == 1
            assert (
                lb_findings[0].title
                == "Nginx Backend Error Rate Elevated"
            )
            assert lb_findings[0].severity == "high"
        else:
            assert lb_findings == []


def test_nginx_raw_logs_detect_reverse_proxy_abuse(tmp_path):
    import json

    from src.detection.web.reverse_proxy_policy import ReverseProxyPolicy

    log_file = tmp_path / "nginx_reverse_proxy_abuse.jsonl"

    cases = [
        ("203.0.113.10", "10.0.1.15", ""),
        (
            "203.0.113.11",
            "api.example.com",
            "198.51.100.10",
        ),
        (
            "10.0.0.5",
            "api.example.com",
            "198.51.100.11",
        ),
        ("203.0.113.12", "api.example.com", ""),
        (
            "203.0.113.13",
            "10.0.1.16",
            "198.51.100.12",
        ),
    ]

    records = [
        {
            "time": f"2026-10-23T10:00:{index:02d}Z",
            "remote_addr": client_ip,
            "request_method": "GET",
            "request_uri": "/v1/users",
            "status": 200,
            "host": host,
            "server_name": "api.example.com",
            "server_port": 443,
            "http_x_forwarded_for": forwarded_for,
        }
        for index, (client_ip, host, forwarded_for)
        in enumerate(cases)
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)

    assert len(events) == 5
    assert all(event.source == "nginx" for event in events)

    assert [
        (event.client_ip, event.host, event.forwarded_for)
        for event in events
    ] == [
        (
            client_ip,
            host,
            [forwarded_for] if forwarded_for else [],
        )
        for client_ip, host, forwarded_for in cases
    ]

    policy = ReverseProxyPolicy(
        trusted_proxy_networks=["10.0.0.5/32"]
    )

    result = run_web_infrastructure_detection_pipeline(
        events,
        reverse_proxy_policy=policy,
    )

    proxy_findings = [
        finding
        for finding in result.findings
        if finding.source == "Nginx Reverse Proxy Detector"
    ]

    assert len(proxy_findings) == 4

    assert {
        (finding.title, finding.severity, finding.ip)
        for finding in proxy_findings
    } == {
        (
            "Potential Backend Exposure Through Host Header",
            "high",
            "203.0.113.10",
        ),
        (
            "Untrusted X-Forwarded-For Header Detected",
            "medium",
            "203.0.113.11",
        ),
        (
            "Potential Backend Exposure Through Host Header",
            "high",
            "203.0.113.13",
        ),
        (
            "Untrusted X-Forwarded-For Header Detected",
            "medium",
            "203.0.113.13",
        ),
    }


def test_nginx_raw_logs_detect_websocket_upgrade_anomalies(
    tmp_path,
):
    import json

    log_file = tmp_path / "nginx_websocket_upgrade.jsonl"

    cases = [
        ("192.0.2.10", "/admin/socket", 101, "websocket", 443),
        ("192.0.2.11", "/socket", 101, "", 443),
        ("192.0.2.12", "/socket", 101, "websocket", 80),
        ("192.0.2.13", "/socket", 101, "websocket", 443),
        ("192.0.2.14", "/health", 200, "", 443),
    ]

    records = [
        {
            "time": f"2026-10-23T10:00:{index:02d}Z",
            "remote_addr": client_ip,
            "request_method": "GET",
            "request_uri": path,
            "status": status,
            "host": "api.example.com",
            "server_name": "api.example.com",
            "server_port": port,
            "http_upgrade": upgrade,
        }
        for index, (
            client_ip,
            path,
            status,
            upgrade,
            port,
        ) in enumerate(cases)
    ]

    log_file.write_text(
        "".join(
            json.dumps(record) + "\n"
            for record in records
        ),
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)

    assert len(events) == 5
    assert all(event.source == "nginx" for event in events)

    assert [
        (
            event.client_ip,
            event.path,
            event.status_code,
            event.websocket_upgrade,
            event.server_port,
        )
        for event in events
    ] == [
        (
            client_ip,
            path,
            status,
            upgrade == "websocket",
            port,
        )
        for client_ip, path, status, upgrade, port in cases
    ]

    result = run_web_infrastructure_detection_pipeline(
        events,
        web_security_baseline={
            "allowed_websocket_paths": ["/socket"],
        },
    )

    websocket_findings = [
        finding
        for finding in result.findings
        if finding.source == "WebSocket Upgrade Detector"
    ]

    assert len(websocket_findings) == 3

    assert {
        (
            finding.title,
            finding.severity,
            finding.ip,
        )
        for finding in websocket_findings
    } == {
        (
            "Unexpected WebSocket Upgrade Path",
            "medium",
            "192.0.2.10",
        ),
        (
            "Unexpected HTTP Protocol Switch",
            "medium",
            "192.0.2.11",
        ),
        (
            "WebSocket Upgrade Without TLS",
            "high",
            "192.0.2.12",
        ),
    }


def test_waf_cdn_raw_logs_preserve_websocket_upgrade_semantics(
    tmp_path,
):
    import json

    log_file = tmp_path / "waf_websocket_upgrade.jsonl"

    records = [
        {
            "timestamp": "2026-10-23T10:00:00Z",
            "client_ip": "192.0.2.10",
            "method": "GET",
            "path": "/socket",
            "status_code": 101,
            "host": "api.example.com",
            "request_headers": {
                "Upgrade": "websocket",
                "Connection": "Upgrade",
            },
        },
        {
            "timestamp": "2026-10-23T10:00:01Z",
            "client_ip": "192.0.2.11",
            "method": "GET",
            "path": "/socket",
            "status_code": 101,
            "host": "api.example.com",
            "request_headers": {},
        },
    ]

    log_file.write_text(
        "".join(
            json.dumps(record) + "\n"
            for record in records
        ),
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(str(log_file))

    assert len(events) == 2
    assert all(event.source == "waf_cdn" for event in events)
    assert [event.status_code for event in events] == [101, 101]

    assert (
        events[0].request_headers.get("Upgrade")
        == "websocket"
    )
    assert "Upgrade" not in events[1].request_headers

    result = run_web_infrastructure_detection_pipeline(events)

    protocol_switch_findings = [
        finding
        for finding in result.findings
        if (
            finding.source == "WebSocket Upgrade Detector"
            and finding.title == "Unexpected HTTP Protocol Switch"
        )
    ]

    assert [
        (finding.title, finding.ip)
        for finding in protocol_switch_findings
    ] == [
        (
            "Unexpected HTTP Protocol Switch",
            "192.0.2.11",
        ),
    ]


def test_waf_cdn_raw_logs_detect_websocket_without_tls(
    tmp_path,
):
    import json

    log_file = tmp_path / "waf_websocket_ports.jsonl"

    cases = [
        ("192.0.2.10", 80),
        ("192.0.2.11", 443),
        ("192.0.2.12", None),
    ]

    records = [
        {
            "timestamp": f"2026-10-23T10:00:{index:02d}Z",
            "client_ip": client_ip,
            "method": "GET",
            "path": "/socket",
            "status_code": 101,
            "host": "api.example.com",
            "request_headers": {
                "Upgrade": "websocket",
                "Connection": "Upgrade",
            },
            **(
                {"server_port": port}
                if port is not None
                else {}
            ),
        }
        for index, (client_ip, port) in enumerate(cases)
    ]

    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(str(log_file))

    assert len(events) == 3
    assert all(event.source == "waf_cdn" for event in events)
    assert all(event.websocket_upgrade for event in events)

    assert [event.server_port for event in events] == [
        80,
        443,
        0,
    ]

    result = run_web_infrastructure_detection_pipeline(
        events,
        web_security_baseline={
            "allowed_websocket_paths": ["/socket"],
        },
    )

    websocket_findings = [
        finding
        for finding in result.findings
        if finding.source == "WebSocket Upgrade Detector"
    ]

    assert [
        (finding.title, finding.severity, finding.ip)
        for finding in websocket_findings
    ] == [
        (
            "WebSocket Upgrade Without TLS",
            "high",
            "192.0.2.10",
        ),
    ]


def test_waf_cdn_raw_logs_detect_waf_security_events(tmp_path):
    import json

    log_file = tmp_path / "waf_security_events.jsonl"

    cases = [
        ("192.0.2.10", "block", "1001"),
        ("192.0.2.10", "block", "1002"),
        ("192.0.2.10", "block", "1001"),
        ("192.0.2.11", "block", "1001"),
        ("192.0.2.11", "block", "1001"),
        ("192.0.2.11", "block", "1001"),
        ("192.0.2.12", "block", "1001"),
        ("192.0.2.12", "block", "1002"),
        ("192.0.2.13", "block", "1001"),
        ("192.0.2.13", "block", "1001"),
        ("192.0.2.14", "allow", "1001"),
        ("192.0.2.14", "allow", "1002"),
        ("192.0.2.14", "allow", "1003"),
    ]

    records = [
        {
            "timestamp": f"2026-10-23T10:00:{index:02d}Z",
            "client_ip": client_ip,
            "method": "GET",
            "path": "/v1/products",
            "status_code": 403 if action == "block" else 200,
            "host": "api.example.com",
            "provider": "cloudflare",
            "action": action,
            "rule_id": rule_id,
        }
        for index, (client_ip, action, rule_id)
        in enumerate(cases)
    ]

    log_file.write_text(
        "".join(
            json.dumps(record) + "\n"
            for record in records
        ),
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(str(log_file))

    assert len(events) == len(cases)
    assert all(event.source == "waf_cdn" for event in events)

    assert [
        (
            event.client_ip,
            event.metadata["waf_action"],
            event.metadata["waf_rule_id"],
        )
        for event in events
    ] == cases

    result = run_web_infrastructure_detection_pipeline(events)

    waf_findings = [
        finding
        for finding in result.findings
        if finding.source == "WAF Security Detector"
    ]

    assert sorted(
        (finding.title, finding.severity, finding.ip)
        for finding in waf_findings
    ) == sorted([
        (
            "Repeated WAF Blocks Detected",
            "high",
            "192.0.2.10",
        ),
        (
            "Multiple WAF Rules Triggered",
            "high",
            "192.0.2.10",
        ),
        (
            "Repeated WAF Blocks Detected",
            "high",
            "192.0.2.11",
        ),
        (
            "Multiple WAF Rules Triggered",
            "high",
            "192.0.2.12",
        ),
    ])


def test_waf_cdn_raw_logs_detect_tls_metadata_anomalies(
    tmp_path,
):
    import json

    log_file = tmp_path / "waf_tls_metadata.jsonl"

    cases = [
        (
            "192.0.2.10",
            "TLSv1.0",
            "api.example.com",
            "api.example.com",
            443,
        ),
        (
            "192.0.2.11",
            "TLSv1.3",
            "other.example.com",
            "api.example.com",
            443,
        ),
        (
            "192.0.2.12",
            "",
            "api.example.com",
            "api.example.com",
            443,
        ),
        (
            "192.0.2.13",
            "TLSv1.3",
            "api.example.com",
            "api.example.com",
            443,
        ),
        (
            "192.0.2.14",
            "",
            "api.example.com",
            "api.example.com",
            0,
        ),
    ]

    records = [
        {
            "timestamp": f"2026-10-23T10:00:{index:02d}Z",
            "client_ip": client_ip,
            "method": "GET",
            "path": "/v1/status",
            "status_code": 200,
            "host": host,
            "tls_version": tls_version,
            "sni": sni,
            "server_port": port,
        }
        for index, (
            client_ip,
            tls_version,
            sni,
            host,
            port,
        ) in enumerate(cases)
    ]

    log_file.write_text(
        "".join(
            json.dumps(record) + "\n"
            for record in records
        ),
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(str(log_file))

    assert len(events) == 5
    assert all(event.source == "waf_cdn" for event in events)

    assert [
        (
            event.client_ip,
            event.tls_version,
            event.sni,
            event.host,
            event.server_port,
        )
        for event in events
    ] == cases

    result = run_web_infrastructure_detection_pipeline(events)

    tls_findings = [
        finding
        for finding in result.findings
        if finding.source == "TLS Metadata Detector"
    ]

    assert len(tls_findings) == 3

    assert {
        (
            finding.title,
            finding.severity,
            finding.ip,
            finding.port,
        )
        for finding in tls_findings
    } == {
        (
            "Weak TLS Version Detected",
            "high",
            "192.0.2.10",
            443,
        ),
        (
            "TLS SNI and Host Header Mismatch",
            "medium",
            "192.0.2.11",
            443,
        ),
        (
            "Missing TLS Metadata on HTTPS Port",
            "medium",
            "192.0.2.12",
            443,
        ),
    }


def test_waf_cdn_raw_logs_detect_http_protocol_metadata_anomalies(
    tmp_path,
):
    import json

    log_file = tmp_path / "waf_http_protocol.jsonl"

    cases = [
        (
            "192.0.2.10",
            "HTTP/1.0",
            {},
        ),
        (
            "192.0.2.11",
            "HTTP/2",
            {"ConNeCtIoN": "keep-alive"},
        ),
        (
            "192.0.2.12",
            "HTTP/2.0",
            {"TrAnSfEr-EnCoDiNg": "chunked"},
        ),
        (
            "192.0.2.13",
            "HTTP/2",
            {
                "Connection": "keep-alive",
                "Transfer-Encoding": "chunked",
            },
        ),
        (
            "192.0.2.14",
            "HTTP/2",
            {},
        ),
        (
            "192.0.2.15",
            "HTTP/1.1",
            {
                "Connection": "keep-alive",
                "Transfer-Encoding": "chunked",
            },
        ),
    ]

    records = [
        {
            "timestamp": f"2026-10-23T10:00:{index:02d}Z",
            "client_ip": client_ip,
            "method": "GET",
            "path": "/v1/status",
            "status_code": 200,
            "protocol": protocol,
            "host": "api.example.com",
            "tls_version": "TLSv1.3",
            "sni": "api.example.com",
            "server_port": 443,
            "request_headers": headers,
        }
        for index, (client_ip, protocol, headers)
        in enumerate(cases)
    ]

    log_file.write_text(
        "".join(
            json.dumps(record) + "\n"
            for record in records
        ),
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(str(log_file))

    assert len(events) == len(cases)
    assert all(event.source == "waf_cdn" for event in events)

    assert [
        (
            event.client_ip,
            event.protocol,
            event.request_headers,
        )
        for event in events
    ] == cases

    result = run_web_infrastructure_detection_pipeline(events)

    protocol_findings = [
        finding
        for finding in result.findings
        if finding.source == "HTTP Protocol Metadata Detector"
    ]

    assert len(protocol_findings) == 5

    assert sorted(
        (finding.title, finding.severity, finding.ip)
        for finding in protocol_findings
    ) == sorted([
        (
            "Legacy HTTP/1.0 Request Detected",
            "low",
            "192.0.2.10",
        ),
        (
            "HTTP/2 Connection Header Detected",
            "high",
            "192.0.2.11",
        ),
        (
            "HTTP/2 Transfer-Encoding Header Detected",
            "high",
            "192.0.2.12",
        ),
        (
            "HTTP/2 Connection Header Detected",
            "high",
            "192.0.2.13",
        ),
        (
            "HTTP/2 Transfer-Encoding Header Detected",
            "high",
            "192.0.2.13",
        ),
    ])


def test_waf_cdn_raw_logs_detect_web_baseline_deviations(
    tmp_path,
):
    import json

    log_file = tmp_path / "waf_web_baseline.jsonl"

    cases = [
        (
            "192.0.2.10",
            "/v1/profile",
            "SQLMAP/1.8",
            "TLSv1.3",
            {},
        ),
        (
            "192.0.2.11",
            "/v1/profile",
            "ExampleMobileApp/2.4",
            "TLSv1.1",
            {},
        ),
        (
            "192.0.2.12",
            "/admin/socket?channel=events",
            "ExampleMobileApp/2.4",
            "TLSv1.3",
            {"Upgrade": "websocket"},
        ),
        (
            "192.0.2.13",
            "/socket?channel=events",
            "ExampleMobileApp/2.4",
            "TLSv1.3",
            {"Upgrade": "websocket"},
        ),
        (
            "192.0.2.14",
            "/v1/status",
            "ExampleMobileApp/2.4",
            "TLSv1.2",
            {},
        ),
    ]

    records = [
        {
            "timestamp": f"2026-10-23T10:00:{index:02d}Z",
            "client_ip": client_ip,
            "method": "GET",
            "path": path,
            "status_code": 101 if headers else 200,
            "host": "api.example.com",
            "server_port": 443,
            "tls_version": tls_version,
            "sni": "api.example.com",
            "user_agent": user_agent,
            "request_headers": headers,
        }
        for index, (
            client_ip,
            path,
            user_agent,
            tls_version,
            headers,
        ) in enumerate(cases)
    ]

    log_file.write_text(
        "".join(
            json.dumps(record) + "\n"
            for record in records
        ),
        encoding="utf-8",
    )

    events = parse_waf_cdn_log(str(log_file))

    assert len(events) == 5
    assert all(event.source == "waf_cdn" for event in events)

    assert [
        (
            event.client_ip,
            event.path,
            event.user_agent,
            event.tls_version,
        )
        for event in events
    ] == [
        (client_ip, path, user_agent, tls_version)
        for client_ip, path, user_agent, tls_version, _
        in cases
    ]

    assert [
        event.websocket_upgrade for event in events
    ] == [
        False,
        False,
        True,
        True,
        False,
    ]

    baseline = {
        "allowed_tls_versions": [
            "TLSv1.2",
            "TLSv1.3",
        ],
        "allowed_websocket_paths": [
            "/socket",
        ],
        "suspicious_user_agent_markers": [
            "sqlmap",
        ],
    }

    result = run_web_infrastructure_detection_pipeline(
        events,
        web_security_baseline=baseline,
    )

    baseline_findings = [
        finding
        for finding in result.findings
        if finding.source == "Web Baseline Detector"
    ]

    assert len(baseline_findings) == 3

    assert {
        (
            finding.title,
            finding.severity,
            finding.ip,
        )
        for finding in baseline_findings
    } == {
        (
            "Threat Intelligence User-Agent Match in Web Activity",
            "medium",
            "192.0.2.10",
        ),
        (
            "TLS Version Deviates from Web Baseline",
            "medium",
            "192.0.2.11",
        ),
        (
            "WebSocket Path Deviates from Web Baseline",
            "medium",
            "192.0.2.12",
        ),
    }


def test_haproxy_raw_logs_detect_load_balancer_anomalies(
    tmp_path,
):
    from src.parsers.haproxy_log_parser import (
        parse_haproxy_http_log,
    )

    log_file = tmp_path / "haproxy_anomalies.log"

    cases = [
        ("192.0.2.10", "<NOSRV>", "----", 503),
        ("192.0.2.11", "api-01", "SC--", 503),
        ("192.0.2.12", "api-02", "----", 502),
        ("192.0.2.13", "api-03", "----", 200),
        ("192.0.2.14", "api-04", "----", 404),
    ]

    lines = [
        (
            f"{client_ip}:54321 "
            f"[23/Oct/2026:10:00:{index:02d}.000 +0000] "
            f"public_frontend api_backend/{backend} "
            f"0/0/0/0/1 {status} 128 "
            f"- - {termination_state} "
            f"0/0/0/0/0 0/0 "
            f'"GET /v1/products HTTP/1.1"'
        )
        for index, (
            client_ip,
            backend,
            termination_state,
            status,
        ) in enumerate(cases)
    ]

    log_file.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )

    events = parse_haproxy_http_log(str(log_file))

    assert len(events) == len(cases)
    assert all(event.source == "haproxy" for event in events)

    assert [
        (
            event.client_ip,
            event.backend,
            event.metadata["termination_state"],
            event.status_code,
        )
        for event in events
    ] == cases

    result = run_web_infrastructure_detection_pipeline(events)

    haproxy_findings = [
        finding
        for finding in result.findings
        if finding.source == "HAProxy Load Balancer Detector"
    ]

    assert len(haproxy_findings) == 3

    assert {
        (finding.title, finding.severity, finding.ip)
        for finding in haproxy_findings
    } == {
        (
            "HAProxy Backend Unavailable",
            "high",
            "192.0.2.10",
        ),
        (
            "HAProxy Backend Unavailable",
            "high",
            "192.0.2.11",
        ),
        (
            "HAProxy Backend Server Error",
            "medium",
            "192.0.2.12",
        ),
    }


def test_apache_raw_logs_detect_web_shell_activity(tmp_path):
    access_log = tmp_path / "apache_access.log"
    vhost_log = tmp_path / "apache_vhost_access.log"

    access_cases = [
        ("192.0.2.10", "/uploads/invoice.phtml"),
        ("192.0.2.11", "/index.php?cmd=whoami"),
        ("192.0.2.12", "/application/login.php"),
    ]

    vhost_cases = [
        ("admin.example.com", "192.0.2.13", "/shell.php"),
        ("api.example.com", "192.0.2.14", "/api/health"),
    ]

    def make_log_line(client_ip, path, index, vhost=""):
        prefix = f"{vhost} " if vhost else ""

        return (
            f"{prefix}{client_ip} - - "
            f"[23/Oct/2026:10:00:{index:02d} +0000] "
            f'"GET {path} HTTP/1.1" '
            f'200 512 "-" "Mozilla/5.0"'
        )

    access_log.write_text(
        "\n".join(
            make_log_line(client_ip, path, index)
            for index, (client_ip, path)
            in enumerate(access_cases)
        ) + "\n",
        encoding="utf-8",
    )

    vhost_log.write_text(
        "\n".join(
            make_log_line(
                client_ip,
                path,
                index + 3,
                vhost,
            )
            for index, (vhost, client_ip, path)
            in enumerate(vhost_cases)
        ) + "\n",
        encoding="utf-8",
    )

    events = (
        parse_apache_access_log(str(access_log))
        + parse_apache_vhost_access_log(str(vhost_log))
    )

    assert len(events) == 5
    assert all(event.source == "apache" for event in events)

    assert [
        (event.client_ip, event.path)
        for event in events
    ] == [
        ("192.0.2.10", "/uploads/invoice.phtml"),
        ("192.0.2.11", "/index.php?cmd=whoami"),
        ("192.0.2.12", "/application/login.php"),
        ("192.0.2.13", "/shell.php"),
        ("192.0.2.14", "/api/health"),
    ]

    assert events[3].virtual_host == "admin.example.com"
    assert events[4].virtual_host == "api.example.com"

    result = run_web_infrastructure_detection_pipeline(events)

    shell_findings = [
        finding
        for finding in result.findings
        if finding.source == "Apache Web Shell Detector"
    ]

    assert len(shell_findings) == 3

    assert {
        (finding.title, finding.severity, finding.ip)
        for finding in shell_findings
    } == {
        (
            "Potential Apache Web Shell Access",
            "high",
            "192.0.2.10",
        ),
        (
            "Potential Web Shell Command Execution",
            "critical",
            "192.0.2.11",
        ),
        (
            "Potential Apache Web Shell Access",
            "high",
            "192.0.2.13",
        ),
    }


def test_apache_raw_log_preserves_critical_web_shell_signal(
    tmp_path,
):
    log_file = tmp_path / "apache_web_shell_combined.log"

    attack_path = "/uploads/shell.phtml?cmd=whoami"

    log_file.write_text(
        '192.0.2.20 - - '
        '[23/Oct/2026:10:00:00 +0000] '
        f'"GET {attack_path} HTTP/1.1" '
        '200 512 "-" "Mozilla/5.0"\n',
        encoding="utf-8",
    )

    events = parse_apache_access_log(str(log_file))

    assert len(events) == 1
    assert events[0].source == "apache"
    assert events[0].path == attack_path

    result = run_web_infrastructure_detection_pipeline(events)

    shell_findings = [
        finding
        for finding in result.findings
        if finding.source == "Apache Web Shell Detector"
    ]

    assert any(
        finding.title == "Potential Web Shell Command Execution"
        and finding.severity == "critical"
        and finding.ip == "192.0.2.20"
        for finding in shell_findings
    )


def test_nginx_error_raw_logs_detect_upstream_failures(
    tmp_path,
):
    log_file = tmp_path / "nginx_upstream_errors.log"

    cases = [
        (
            "192.0.2.10",
            "upstream timed out while reading response header",
            True,
        ),
        (
            "192.0.2.11",
            "connect() failed (111: Connection refused)",
            True,
        ),
        (
            "192.0.2.12",
            "upstream timed out while reading response header",
            False,
        ),
        (
            "192.0.2.13",
            "upstream response completed successfully",
            True,
        ),
    ]

    lines = []

    for index, (client_ip, message, has_upstream) in enumerate(
        cases
    ):
        details = (
            f"123#0: *{index + 1} {message}, "
            f"client: {client_ip}, "
            "server: api.example.com, "
            'request: "GET /v1/profile HTTP/1.1"'
        )

        if has_upstream:
            details += (
                ', upstream: "http://10.0.0.10:8080"'
            )

        details += ', host: "api.example.com"'

        lines.append(
            f"2026/10/23 10:00:{index:02d} "
            f"[error] {details}"
        )

    log_file.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )

    events = parse_nginx_error_log(str(log_file))

    assert len(events) == 4
    assert all(event.source == "nginx_error" for event in events)

    assert [event.client_ip for event in events] == [
        case[0] for case in cases
    ]

    assert all(
        event.path == "/v1/profile"
        for event in events
    )

    assert [
        bool(event.upstream) for event in events
    ] == [
        True,
        True,
        False,
        True,
    ]

    assert all(
        event.metadata.get("message")
        for event in events
    )

    result = run_web_infrastructure_detection_pipeline(events)

    upstream_findings = [
        finding
        for finding in result.findings
        if finding.source == "Nginx Upstream Error Detector"
    ]

    assert len(upstream_findings) == 2

    assert {
        (finding.title, finding.severity, finding.ip)
        for finding in upstream_findings
    } == {
        (
            "Nginx Upstream Timeout Detected",
            "high",
            "192.0.2.10",
        ),
        (
            "Nginx Upstream Connection Failure Detected",
            "high",
            "192.0.2.11",
        ),
    }


def test_nginx_error_raw_log_detects_no_live_upstreams_without_address(
    tmp_path,
):
    log_file = tmp_path / "nginx_no_live_upstreams.log"

    cases = [
        (
            "192.0.2.10",
            "no live upstreams while connecting to upstream",
        ),
        (
            "192.0.2.11",
            'open() "/var/www/html/missing" failed',
        ),
        (
            "192.0.2.12",
            "upstream timed out while reading response header",
        ),
    ]

    lines = [
        (
            f"2026/10/23 10:00:{index:02d} "
            f"[error] 123#0: *{index + 1} {message}, "
            f"client: {client_ip}, "
            "server: api.example.com, "
            'request: "GET /v1/profile HTTP/1.1", '
            'host: "api.example.com"'
        )
        for index, (client_ip, message) in enumerate(cases)
    ]

    log_file.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )

    events = parse_nginx_error_log(str(log_file))

    assert len(events) == 3
    assert all(event.source == "nginx_error" for event in events)
    assert all(not event.upstream for event in events)

    assert [
        event.client_ip for event in events
    ] == [
        client_ip for client_ip, _ in cases
    ]

    assert "no live upstreams" in (
        events[0].metadata["message"].lower()
    )

    result = run_web_infrastructure_detection_pipeline(events)

    upstream_findings = [
        finding
        for finding in result.findings
        if finding.source == "Nginx Upstream Error Detector"
    ]

    assert [
        (finding.title, finding.severity, finding.ip)
        for finding in upstream_findings
    ] == [
        (
            "Nginx Upstream Connection Failure Detected",
            "high",
            "192.0.2.10",
        ),
    ]


def test_nginx_json_raw_logs_detect_ssrf_internal_targets(tmp_path):
    import json

    log_file = tmp_path / "nginx_ssrf.jsonl"

    cases = [
        (
            "192.0.2.10",
            "/fetch?url=http%3A%2F%2F169.254.169.254"
            "%2Flatest%2Fmeta-data%2F",
        ),
        (
            "192.0.2.11",
            "/proxy?target=http://localhost:8080/admin",
        ),
        (
            "192.0.2.12",
            "/fetch?url=https://example.com/avatar.png",
        ),
    ]

    lines = []

    for index, (client_ip, path) in enumerate(cases):
        record = {
            "time": f"2026-10-23T10:00:{index:02d}Z",
            "remote_addr": client_ip,
            "request_method": "GET",
            "request_uri": path,
            "status": 200,
            "host": "api.example.com",
        }
        lines.append(json.dumps(record))

    log_file.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )

    events = parse_nginx_json_log(log_file)

    assert len(events) == 3

    assert [
        (event.source, event.client_ip, event.path)
        for event in events
    ] == [
        ("nginx", client_ip, path)
        for client_ip, path in cases
    ]

    result = run_web_infrastructure_detection_pipeline(events)

    ssrf_findings = [
        finding
        for finding in result.findings
        if finding.source == "SSRF Indicator Detector"
    ]

    assert len(ssrf_findings) == 2

    assert {
        (finding.title, finding.severity, finding.ip)
        for finding in ssrf_findings
    } == {
        (
            "Potential SSRF Request to Internal Target",
            "high",
            "192.0.2.10",
        ),
        (
            "Potential SSRF Request to Internal Target",
            "high",
            "192.0.2.11",
        ),
    }


def test_haproxy_raw_logs_preserve_hashed_session_affinity(tmp_path):
    log_file = tmp_path / "haproxy_session_affinity.log"

    session_hash = "sha256:" + "a" * 64

    def make_line(second, backend, extra=""):
        return (
            f"192.0.2.10:51234 "
            f"[23/Oct/2026:10:00:{second:02d}.000] "
            f"frontend-a backend-pool/{backend} "
            "0/0/0/0/15 200 512 - - ---- "
            f"0/0/0/0/0 0/0 {extra}"
            '"GET /profile HTTP/1.1"'
        )

    log_file.write_text(
        "\n".join(
            [
                make_line(
                    0,
                    "backend-a",
                    f"session_id_hash={session_hash} ",
                ),
                make_line(
                    1,
                    "backend-b",
                    f"session_id_hash={session_hash} ",
                ),
                make_line(
                    2,
                    "backend-c",
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    events = parse_haproxy_http_log(str(log_file))

    assert len(events) == 3
    assert all(event.source == "haproxy" for event in events)

    assert [event.backend for event in events] == [
        "backend-a",
        "backend-b",
        "backend-c",
    ]

    assert [
        event.metadata.get("session_id_hash")
        for event in events
    ] == [
        session_hash,
        session_hash,
        None,
    ]

    result = run_web_infrastructure_detection_pipeline(events)

    session_findings = [
        finding
        for finding in result.findings
        if finding.source == "Load Balancer Session Detector"
    ]

    assert len(session_findings) == 1

    finding = session_findings[0]

    assert finding.title == "Load Balancer Session Affinity Anomaly"
    assert finding.severity == "medium"
    assert finding.ioc_value == session_hash
    assert finding.ip == "192.0.2.10"


def test_haproxy_raw_logs_reject_invalid_and_injected_session_hash(
    tmp_path,
):
    log_file = tmp_path / "haproxy_invalid_sessions.log"

    valid_hash = "sha256:" + "a" * 64

    cases = [
        (
            "session_id_hash=sha256:" + "a" * 63 + " ",
            "/profile",
        ),
        (
            "session_id_hash=sha256:" + "A" * 64 + " ",
            "/profile",
        ),
        (
            "",
            f"/profile?session_id_hash={valid_hash}",
        ),
        (
            "",
            "/profile",
        ),
    ]

    lines = []

    for index, (extra, path) in enumerate(cases):
        lines.append(
            f"192.0.2.10:51234 "
            f"[23/Oct/2026:10:00:{index:02d}.000] "
            f"frontend-a backend-pool/backend-{index} "
            "0/0/0/0/15 200 512 - - ---- "
            f"0/0/0/0/0 0/0 {extra}"
            f'"GET {path} HTTP/1.1"'
        )

    log_file.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )

    events = parse_haproxy_http_log(str(log_file))

    assert len(events) == 4

    assert all(
        event.source == "haproxy"
        for event in events
    )

    assert [
        event.backend for event in events
    ] == [
        "backend-0",
        "backend-1",
        "backend-2",
        "backend-3",
    ]

    assert all(
        "session_id_hash" not in event.metadata
        for event in events
    )

    result = run_web_infrastructure_detection_pipeline(events)

    session_findings = [
        finding
        for finding in result.findings
        if finding.source == "Load Balancer Session Detector"
    ]

    assert session_findings == []
