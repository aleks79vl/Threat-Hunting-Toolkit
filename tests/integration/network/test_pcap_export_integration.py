from pathlib import Path

import pytest
import struct

from src.parsers.pcap_exporter import export_pcap_to_csv
from src.parsers.wireshark_csv_parser import parse_wireshark_csv
from src.utils.tshark_dependency import is_tshark_available


PCAP_FILE = Path("data/raw/pcap/sample.pcap")
PCAPNG_FILE = Path("data/raw/pcap/sample.pcapng")


def get_sample_capture():
    if PCAP_FILE.exists():
        return PCAP_FILE

    if PCAPNG_FILE.exists():
        return PCAPNG_FILE

    return None


@pytest.mark.integration
def test_export_sample_pcap_to_csv_and_parse():
    if not is_tshark_available():
        pytest.skip("TShark is not available")

    sample_capture = get_sample_capture()

    if sample_capture is None:
        pytest.skip(
            "Sample PCAP/PCAPNG file is not available"
        )

    output_file = Path(
        "data/processed/pcap/test_sample.csv"
    )

    export_pcap_to_csv(
        str(sample_capture),
        str(output_file),
    )

    assert output_file.exists()

    events = parse_wireshark_csv(
        str(output_file)
    )

    assert len(events) > 0
    assert any(
        event.src_ip or event.dst_ip
        for event in events
    )


@pytest.mark.integration
def test_core11_sample_pcap_protocol_field_completeness(
    tmp_path,
):
    if not is_tshark_available():
        pytest.skip("TShark is not available")

    if not PCAP_FILE.is_file():
        pytest.skip("CORE-11 sample.pcap fixture unavailable")

    output_file = tmp_path / "core11_protocols.csv"

    export_pcap_to_csv(
        str(PCAP_FILE),
        str(output_file),
    )

    assert output_file.is_file()

    events = parse_wireshark_csv(str(output_file))

    assert len(events) == 773

    assert all(event.protocol for event in events)

    protocols = {event.protocol for event in events}

    assert {"TCP", "DNS", "HTTP"}.issubset(protocols)


@pytest.mark.integration
def test_core11_synthetic_pcap_protocol_export(tmp_path):
    if not is_tshark_available():
        pytest.skip("TShark is not available")

    # Synthetic Ethernet/IPv4 packets:
    # one UDP DNS query and one TCP SYN packet.
    # IP addresses are documentation-only ranges.
    frames = [
        bytes.fromhex(
            "00112233445566778899aabb0800"
            "450000391234000040117c2e"
            "c000020ac6336414"
            "14e9003500251c92"
            "123401000001000000000000"
            "076578616d706c6503636f6d0000010001"
        ),
        bytes.fromhex(
            "00112233445566778899aabb0800"
            "450000281234000040067c4a"
            "c000020ac6336414"
            "c00001bb0000000100000000"
            "50022000e1d30000"
        ),
    ]

    pcap_file = tmp_path / "core11_synthetic.pcap"
    csv_file = tmp_path / "core11_synthetic.csv"

    with pcap_file.open("wb") as file:
        # PCAP global header: Ethernet link type.
        file.write(
            struct.pack(
                "<IHHIIII",
                0xA1B2C3D4,
                2,
                4,
                0,
                0,
                65535,
                1,
            )
        )

        for index, frame in enumerate(frames):
            file.write(
                struct.pack(
                    "<IIII",
                    1784202420,
                    index,
                    len(frame),
                    len(frame),
                )
            )
            file.write(frame)

    export_pcap_to_csv(
        str(pcap_file),
        str(csv_file),
    )

    events = parse_wireshark_csv(str(csv_file))

    assert len(events) == 2
    assert [event.protocol for event in events] == [
        "DNS",
        "TCP",
    ]

    assert all(event.timestamp for event in events)
    assert all(event.src_ip and event.dst_ip for event in events)
