import random
from types import SimpleNamespace

import pytest

from pcap.element_buffer import PcapElementBuffer
from pcap.header.packet_header import PcapPacketHeader

SEC = 1_780_000_000 * 1_000_000


def repair(offsets: list[int]) -> list[int]:
    headers = []
    for offset in offsets:
        header = PcapPacketHeader()
        header.set_timestamp_us(SEC + offset)
        headers.append(header)
    elements = [SimpleNamespace(get_pcap_packet_header=lambda h=h: h) for h in headers]
    PcapElementBuffer("/AM20_20260529085604.pcap", elements).update_timestamp()
    assert all(0 <= h.caputime < 1_000_000 for h in headers)
    return [h.get_timestamp_us() - SEC for h in headers]


@pytest.mark.parametrize(
    ("offsets", "expected"),
    [
        ([0, 10, 20, 30], [0, 10, 20, 30]),
        ([0, 500, 600, 100, 700], [0, 50, 100, 100, 700]),
        ([999_990, 1_000_500, 1_000_010], [999_990, 1_000_010, 1_000_010]),
        ([500, 600, 100, 700], [100, 100, 100, 700]),
    ],
    ids=["ordered", "interpolated", "across_second", "no_packet_before"],
)
def test_out_of_order_times_are_repaired(offsets, expected):
    assert repair(offsets) == expected


def test_repaired_times_never_go_backwards():
    rng = random.Random(1)
    for _ in range(500):
        repaired = repair([rng.randrange(2_000_000) for _ in range(rng.randrange(2, 30))])
        assert repaired == sorted(repaired)
