"""Customs declaration streaming protocol state machine with span alignment."""

from .contracts import (
    AutomatonConfig,
    AutomatonErrorCode,
    AutomatonFault,
    AutomatonOutput,
    CustomsLineItem,
    DeclarationRecord,
    FieldSpan,
)
from .service import DeclarationAutomaton

__all__ = [
    "AutomatonConfig",
    "AutomatonErrorCode",
    "AutomatonFault",
    "AutomatonOutput",
    "CustomsLineItem",
    "DeclarationAutomaton",
    "DeclarationRecord",
    "FieldSpan",
]
