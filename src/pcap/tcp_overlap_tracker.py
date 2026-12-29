# seq 순으로 정렬된 TCP 패킷에서 이미 지나간 바이트(재전송 중복)와 빠진 바이트(손실)를 계산.
class TcpOverlapTracker:
    def __init__(self) -> None:
        self._next_seq: int | None = None
        self.lost_bytes: int = 0

    def advance(self, seq_num: int, payload_len: int) -> int:
        """payload 앞부분 중 이미 지나간 바이트 수를 반환한다. payload_len과 같으면 전체가 중복이다."""
        # UDP 바디는 seq 개념이 없어 seqNum이 항상 0
        if seq_num == 0:
            return 0

        end_seq = seq_num + payload_len
        if self._next_seq is None:
            self._next_seq = end_seq
            return 0

        if seq_num > self._next_seq:
            self.lost_bytes += seq_num - self._next_seq
        overlap = min(max(self._next_seq - seq_num, 0), payload_len)
        self._next_seq = max(self._next_seq, end_seq)
        return overlap
