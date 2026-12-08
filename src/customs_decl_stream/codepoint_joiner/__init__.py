"""Incremental UTF-8/BOM multi-byte stitcher with exact byte and codepoint spans."""

from .contracts import (
    CodepointSpan,
    DecodeErrorCode,
    DecodeFault,
    JoinedChunk,
    JoinerConfig,
    JoinerSnapshot,
)
from .service import CodepointJoiner

__all__ = [
    "CodepointJoiner",
    "CodepointSpan",
    "DecodeErrorCode",
    "DecodeFault",
    "JoinedChunk",
    "JoinerConfig",
    "JoinerSnapshot",
]
