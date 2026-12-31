from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from python_library.logger.app_logger import AppLogger

from extractor.extract_context import ExtractContext
from extractor.sensors.am20_extract import Am20Extract
from pcap.pcap_factory import PcapFactory
from pcap.tcp_overlap_tracker import TcpOverlapTracker

PAT = b"G@\x00\x31" + b"p" * 20
IDR = b"\x00\x00\x00\x01\x65" + b"i" * 20
TCP, UDP = 6, 17
BASE_SEQ = 1000


@pytest.fixture(autouse=True)
def logger(monkeypatch):
    mock = MagicMock()
    monkeypatch.setattr(AppLogger, "instance", lambda: mock)
    return mock


def frame(payload: bytes, seq: int, proto: int = TCP, options: bytes = b"", padding: bytes = b"") -> bytes:
    if proto == TCP:
        offset = (20 + len(options)) // 4 << 4
        l4 = b"\x00\x01\x00\x02" + seq.to_bytes(4, "big") + bytes(4) + bytes([offset]) + bytes(7) + options
    else:
        l4 = b"\x00\x01\x00\x02" + (8 + len(payload)).to_bytes(2, "big") + bytes(2)
    total_len = 20 + len(l4) + len(payload)
    ipv4 = b"\x45\x00" + total_len.to_bytes(2, "big") + bytes(5) + bytes([proto]) + bytes(10)
    return bytes(12) + b"\x08\x00" + ipv4 + l4 + payload + padding


def pcap(sec: int, frames: list[bytes]) -> bytes:
    data = b"\xd4\xc3\xb2\xa1" + bytes(16) + (1).to_bytes(4, "little")
    for i, f in enumerate(frames):
        size = len(f).to_bytes(4, "little")
        data += sec.to_bytes(4, "little") + (i * 1000).to_bytes(4, "little") + size + size + f
    return data


class FakeStorage:
    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files

    def connect(self) -> None: ...

    def read(self, path: str) -> bytes:
        return self.files[path]


class FakeConverter:
    def __init__(self) -> None:
        self.pushed: list[bytes] = []

    def appendBuffer(self, payload: bytes, nanosec: str, size: int) -> None:
        self.pushed.append(payload)

    def __getattr__(self, name: str):
        return lambda *args: None


def run_extract(tmp_path, before: list[bytes], origin: list[bytes], after: list[bytes]) -> list[bytes]:
    root = "/bucket/VEHICLE-001/camera/AM20/20260529/08/56/AM20_202605290856"
    converter = FakeConverter()
    with patch.object(Am20Extract, "_create_converter", return_value=converter):
        Am20Extract.extract(
            ExtractContext(
                name="t",
                source_storage=None,
                destination_storage=FakeStorage(
                    {f"{root}{s}.pcap": pcap(int(s), f) for s, f in (("03", before), ("04", origin), ("05", after))}
                ),
                tmp_pcap_saved_path=f"{tmp_path}/pcap/",
                tmp_result_saved_path=f"{tmp_path}/result/",
                protocol=SimpleNamespace(srcPath=f"{root}04.pcap", dstPath="/dst", vehicleId="V"),
                gstreamer_state=SimpleNamespace(last_nano_sec=0),
                vehicles=None,
            )
        )
    return converter.pushed


def segments(*payloads: bytes) -> list[tuple[int, bytes]]:
    seq, result = BASE_SEQ, []
    for p in payloads:
        result.append((seq, p))
        seq += len(p)
    return result


@pytest.mark.parametrize("options", [b"", b"\x01" * 12])
def test_retransmitted_payload_is_pushed_once(tmp_path, options):
    s = segments(b"b" * 30, b"b" * 30, PAT, b"x" * 30, IDR, b"y" * 30, b"z" * 30, IDR, b"e" * 30)
    f = [frame(p, seq, options=options) for seq, p in s]
    # x 재전송, y+z 를 합쳐 보낸 재전송
    merged = frame(s[5][1] + s[6][1], s[5][0], options=options)

    pushed = run_extract(tmp_path, f[:2], [f[2], f[3], f[3], f[4], f[5]], [f[6], merged, f[7], f[8]])

    assert b"".join(pushed) == PAT + b"x" * 30 + IDR + b"y" * 30 + b"z" * 30


def test_packet_after_gap_is_kept(tmp_path, logger):
    s = segments(b"b" * 30, b"b" * 30, PAT, b"x" * 30, b"lost", IDR, b"y" * 30, b"z" * 30, IDR, b"e" * 30)
    f = [frame(p, seq) for seq, p in s]

    pushed = run_extract(tmp_path, f[:2], [f[2], f[3], f[5], f[6]], [f[7], f[8], f[9]])

    assert b"".join(pushed) == PAT + b"x" * 30 + IDR + b"y" * 30 + b"z" * 30
    logger.warning.assert_called_once()


def test_udp_packets_are_never_skipped(tmp_path):
    def udp(*payloads: bytes) -> list[bytes]:
        return [frame(p, 0, proto=UDP) for p in payloads]

    pushed = run_extract(
        tmp_path, udp(b"b", b"b"), udp(PAT, b"same", b"same", IDR, b"y"), udp(b"z", IDR, b"e")
    )

    assert b"".join(pushed) == PAT + b"samesame" + IDR + b"yz"


def test_vlan_tagged_packets_are_never_skipped(tmp_path):
    def vlan(*payloads: bytes) -> list[bytes]:
        frames = [frame(p, BASE_SEQ) for p in payloads]
        return [f[:12] + b"\x81\x00\x00\x01" + f[12:] for f in frames]

    pushed = b"".join(
        run_extract(tmp_path, vlan(b"b", b"b"), vlan(PAT, b"same", b"same", IDR, b"y"), vlan(b"z", IDR, b"e"))
    )

    assert pushed.count(b"same") == 2


def test_tracker_counts_lost_bytes():
    tracker = TcpOverlapTracker()
    assert [tracker.advance(100, 10), tracker.advance(115, 10), tracker.advance(115, 10)] == [0, 0, 10]
    assert tracker.lost_bytes == 5


def test_ethernet_padding_is_not_payload():
    body = PcapFactory.packet_payload(1, frame(b"", BASE_SEQ, padding=bytes(6)))
    assert body is not None and len(body.get_data_load()) == 0


def test_zero_ipv4_total_length_keeps_payload():
    data = bytearray(frame(b"video", BASE_SEQ))
    data[16:18] = bytes(2)
    body = PcapFactory.packet_payload(1, bytes(data))
    assert body is not None and body.get_data_load() == b"video"


@pytest.mark.parametrize(("link_type", "header_len"), [(1, 14), (113, 16), (276, 20)])
def test_short_non_udp_packet_does_not_break_parsing(link_type, header_len):
    arp = b"\x00\x01\x08\x00\x06\x04\x00\x01" + bytes(20)
    body = PcapFactory.packet_payload(link_type, bytes(header_len) + arp)
    assert body is not None and len(body.get_data_load()) == 0
    assert body.get_seq_num() == 0
