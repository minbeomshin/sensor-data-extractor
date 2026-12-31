from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class ExtractContext:
    """단일 추출 작업의 입력/주변 상태를 묶는 frozen-like dataclass."""

    name: str
    source_storage: Any
    destination_storage: Any
    tmp_pcap_saved_path: str
    tmp_result_saved_path: str
    protocol: Any
    gstreamer_state: Any
    vehicles: Any
