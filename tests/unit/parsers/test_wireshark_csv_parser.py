import csv

from src.parsers.wireshark_csv_parser import parse_wireshark_csv


def test_parse_wireshark_csv_returns_events():
    events = parse_wireshark_csv(
        "tests/fixtures/wireshark_sample.csv"
    )

    assert len(events) == 2


def test_parse_wireshark_csv_dns_event():
    events = parse_wireshark_csv(
        "tests/fixtures/wireshark_sample.csv"
    )

    dns_event = events[0]

    assert dns_event.protocol == "DNS"
    assert dns_event.src_ip == "192.168.1.10"
    assert dns_event.dst_ip == "8.8.8.8"
    assert dns_event.src_port == "5353"
    assert dns_event.dst_port == "53"
    assert dns_event.dns_query == "example.com"


def test_parse_wireshark_csv_http_event():
    events = parse_wireshark_csv(
        "tests/fixtures/wireshark_sample.csv"
    )

    http_event = events[1]

    assert http_event.protocol == "HTTP"
    assert http_event.src_ip == "192.168.1.20"
    assert http_event.dst_ip == "93.184.216.34"
    assert http_event.src_port == "51514"
    assert http_event.dst_port == "80"
    assert http_event.http_host == "example.com"
    assert http_event.http_uri == "/index.html"


def test_parse_wireshark_csv_preserves_nanosecond_timestamps(
    tmp_path,
):
    csv_file = tmp_path / "network_timestamps.csv"

    timestamps = [
        "1784202420.123456789",
        "1784202420.123456788",
        "1784202420.000000001",
        "1784202420.123456780",
    ]

    fieldnames = [
        "frame.time_epoch",
        "ip.src",
        "ip.dst",
        "_ws.col.Protocol",
    ]

    with open(
        csv_file,
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )

        writer.writeheader()

        for timestamp in timestamps:
            writer.writerow(
                {
                    "frame.time_epoch": timestamp,
                    "ip.src": "192.0.2.10",
                    "ip.dst": "198.51.100.20",
                    "_ws.col.Protocol": "TCP",
                }
            )

    events = parse_wireshark_csv(
        str(csv_file)
    )

    assert len(events) == 4

    assert [
        event.timestamp
        for event in events
    ] == timestamps


def test_parse_wireshark_csv_lowercase_protocol_column(tmp_path):
    csv_file = tmp_path / "lowercase_protocol.csv"

    fieldnames = [
        "frame.time_epoch",
        "ip.src",
        "ip.dst",
        "_ws.col.protocol",
    ]

    with open(
        csv_file,
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for protocol in ("DNS", "HTTP"):
            writer.writerow(
                {
                    "frame.time_epoch": "1784202420.123456789",
                    "ip.src": "192.0.2.10",
                    "ip.dst": "198.51.100.20",
                    "_ws.col.protocol": protocol,
                }
            )

    events = parse_wireshark_csv(str(csv_file))

    assert len(events) == 2
    assert [event.protocol for event in events] == [
        "DNS",
        "HTTP",
    ]


def test_core11_missing_or_empty_protocol_remains_empty(tmp_path):
    cases = [
        ("missing", ["frame.time_epoch"], {}),
        (
            "empty_modern",
            ["frame.time_epoch", "_ws.col.protocol"],
            {"_ws.col.protocol": ""},
        ),
        (
            "empty_legacy",
            ["frame.time_epoch", "_ws.col.Protocol"],
            {"_ws.col.Protocol": ""},
        ),
    ]

    for name, fieldnames, values in cases:
        csv_file = tmp_path / f"{name}.csv"

        with open(
            csv_file,
            "w",
            newline="",
            encoding="utf-8",
        ) as file:
            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames,
            )
            writer.writeheader()
            writer.writerow({
                "frame.time_epoch": "1784202420.123456789",
                **values,
            })

        events = parse_wireshark_csv(str(csv_file))

        assert len(events) == 1
        assert events[0].protocol == ""


def test_core11_modern_protocol_takes_precedence(tmp_path):
    csv_file = tmp_path / "both_protocol_columns.csv"

    with open(
        csv_file,
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "frame.time_epoch",
                "_ws.col.protocol",
                "_ws.col.Protocol",
            ],
        )
        writer.writeheader()
        writer.writerow({
            "frame.time_epoch": "1784202420.123456789",
            "_ws.col.protocol": "DNS",
            "_ws.col.Protocol": "TCP",
        })

    events = parse_wireshark_csv(str(csv_file))

    assert len(events) == 1
    assert events[0].protocol == "DNS"
