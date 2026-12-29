from abc import ABC, abstractmethod
# link type별 (Ethernet / Linux SLL / Linux SLL V2) 본문 파싱 인터페이스를 제공.
class PcapBody(ABC):
    TCP_HEADER_MIN_LEN = 20

    def __init__(self) -> None:
        self.original: bytes | memoryview = b""
        self.dataLoad: bytes | memoryview = b""
        self.seqNum: int = 0
        self.source_port: int = 0
        self.dest_port: int = 0

    @abstractmethod
    def parser_pcap(self, data: bytes | memoryview) -> None: ...

    def get_data_load(self) -> bytes | memoryview:
        return self.dataLoad

    def get_original(self) -> bytes | memoryview:
        return self.original

    def get_seq_num(self) -> int:
        return self.seqNum

    def _parse_tcp(self, data: bytes | memoryview, ipv4_start: int, tcp_start: int) -> None:
        # UDP가 아닌 패킷(ARP, VLAN, IPv6 등)도 모두 TCP 바디로 들어온다. 헤더 위치가 달라
        # 엉뚱한 값을 seq로 읽으면 정상 패킷이 재전송으로 버려지므로 seq 없음(0)으로 둔다
        is_plain_ipv4_tcp = (
            data[ipv4_start : ipv4_start + 1] == b"\x45"
            and data[ipv4_start + 9 : ipv4_start + 10] == b"\x06"
        )
        if not is_plain_ipv4_tcp:
            self.seqNum = 0
            self.dataLoad = data[tcp_start + self.TCP_HEADER_MIN_LEN :]
            return

        self.seqNum = int.from_bytes(data[tcp_start + 4 : tcp_start + 8], "big")
        # TCP 옵션이 있으면 헤더가 20B보다 길고, 짧은 프레임은 뒤에 Ethernet 패딩이 붙는다
        header_len = (int.from_bytes(data[tcp_start + 12 : tcp_start + 13], "big") >> 4) * 4
        ipv4_total_len = int.from_bytes(data[ipv4_start + 2 : ipv4_start + 4], "big")
        # 송신 호스트에서 TSO가 켜진 채 캡처하면 total length가 0으로 기록될 수 있다
        payload_end = ipv4_start + ipv4_total_len if ipv4_total_len else len(data)
        self.dataLoad = data[tcp_start + header_len : payload_end]
