"""Stack-driven JSONL customs declaration automaton with incremental item emission."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Dict, Iterable, List, Set

from customs_decl_stream.hs_tokenizer.contracts import JsonToken, TokenKind

from .contracts import (
    AutomatonConfig,
    AutomatonErrorCode,
    AutomatonFault,
    AutomatonOutput,
    CustomsLineItem,
    DeclarationRecord,
    FieldSpan,
)


@dataclass
class _ContainerFrame:
    kind: str  # "object" or "array"
    expect: str  # object: key_or_end|colon|value|comma_or_end ; array: value_or_end|comma_or_end
    byte_start: int
    cp_start: int
    parent_key: str | None = None
    is_root_decl: bool = False
    is_items_array: bool = False
    is_line_item: bool = False
    current_key: str | None = None
    seen_keys: Set[str] = field(default_factory=set)
    fields: Dict[str, object] = field(default_factory=dict)
    spans: Dict[str, FieldSpan] = field(default_factory=dict)


class DeclarationAutomaton:
    """Consumes streaming JsonTokens and emits offset-aligned items & declarations."""

    def __init__(self, config: AutomatonConfig | None = None) -> None:
        self.config = config or AutomatonConfig()
        self.config.validate()
        self._stack: List[_ContainerFrame] = []
        self._frame_index: int = 0
        self._completed_on_line: bool = False
        self._faulted_line: bool = False
        self._root_fields: Dict[str, object] = {}
        self._root_items: List[CustomsLineItem] = []
        self._root_byte_start: int = 0
        self._root_cp_start: int = 0
        self._last_byte_end: int = 0
        self._last_cp_end: int = 0

    @property
    def active_depth(self) -> int:
        return len(self._stack)

    @property
    def frame_index(self) -> int:
        return self._frame_index

    @property
    def in_partial_frame(self) -> bool:
        return bool(self._stack)

    def current_decl_id(self) -> str | None:
        val = self._root_fields.get("decl_id")
        return str(val) if isinstance(val, str) and val else None

    def set_default_tariff_version(self, version: str) -> None:
        self.config = AutomatonConfig(
            max_nesting_depth=self.config.max_nesting_depth,
            reject_duplicate_keys=self.config.reject_duplicate_keys,
            default_tariff_version=version,
            default_port=self.config.default_port,
        )

    def reset_frame(self, *, advance_frame: bool = True) -> None:
        self._stack.clear()
        self._root_fields.clear()
        self._root_items.clear()
        self._completed_on_line = False
        self._faulted_line = False
        if advance_frame:
            self._frame_index += 1

    def feed_tokens(self, tokens: Iterable[JsonToken], *, eof: bool = False) -> AutomatonOutput:
        emitted_items: List[CustomsLineItem] = []
        completed_decls: List[DeclarationRecord] = []
        faults: List[AutomatonFault] = []

        for tok in tokens:
            self._last_byte_end = tok.byte_end
            self._last_cp_end = tok.cp_end

            if tok.kind == TokenKind.NEWLINE:
                if self._faulted_line:
                    self.reset_frame(advance_frame=True)
                    continue
                if self._stack:
                    faults.append(
                        AutomatonFault(
                            code=AutomatonErrorCode.DECL_TRUNCATED_FRAME,
                            frame_index=self._frame_index,
                            byte_start=self._root_byte_start,
                            byte_end=tok.byte_end,
                            cp_start=self._root_cp_start,
                            cp_end=tok.cp_end,
                            decl_id=self.current_decl_id(),
                            message="newline encountered before customs declaration object closed",
                        )
                    )
                    self.reset_frame(advance_frame=True)
                    continue
                if self._completed_on_line:
                    self._completed_on_line = False
                    self._frame_index += 1
                continue

            if self._faulted_line:
                continue

            if self._completed_on_line and not self._stack:
                faults.append(
                    AutomatonFault(
                        code=AutomatonErrorCode.DECL_TRAILING_TOKENS,
                        frame_index=self._frame_index,
                        byte_start=tok.byte_start,
                        byte_end=tok.byte_end,
                        cp_start=tok.cp_start,
                        cp_end=tok.cp_end,
                        decl_id=None,
                        message=f"unexpected trailing token {tok.kind.value} on completed JSONL line",
                    )
                )
                self._faulted_line = True
                continue

            self._process_token(tok, emitted_items, completed_decls, faults)

        if eof:
            if self._stack and not self._faulted_line:
                faults.append(
                    AutomatonFault(
                        code=AutomatonErrorCode.DECL_TRUNCATED_FRAME,
                        frame_index=self._frame_index,
                        byte_start=self._root_byte_start,
                        byte_end=self._last_byte_end,
                        cp_start=self._root_cp_start,
                        cp_end=self._last_cp_end,
                        decl_id=self.current_decl_id(),
                        message="EOF reached with unclosed customs declaration object",
                    )
                )
                self.reset_frame(advance_frame=True)
            elif self._completed_on_line:
                self._completed_on_line = False
                self._frame_index += 1

        return AutomatonOutput(
            emitted_items=tuple(emitted_items),
            completed_declarations=tuple(completed_decls),
            faults=tuple(faults),
            active_depth=len(self._stack),
            current_frame_index=self._frame_index,
        )

    def _process_token(
        self,
        tok: JsonToken,
        emitted_items: List[CustomsLineItem],
        completed_decls: List[DeclarationRecord],
        faults: List[AutomatonFault],
    ) -> None:
        if not self._stack:
            if tok.kind != TokenKind.LBRACE:
                self._trip_fault(
                    AutomatonErrorCode.DECL_SYNTAX_ERROR,
                    tok,
                    f"customs declaration frame must start with '{{', got {tok.kind.value}",
                    faults,
                )
                return
            self._root_fields = {}
            self._root_items = []
            self._root_byte_start = tok.byte_start
            self._root_cp_start = tok.cp_start
            self._stack.append(
                _ContainerFrame(
                    kind="object",
                    expect="key_or_end",
                    byte_start=tok.byte_start,
                    cp_start=tok.cp_start,
                    is_root_decl=True,
                )
            )
            return

        top = self._stack[-1]
        if top.kind == "object":
            self._step_object(top, tok, emitted_items, completed_decls, faults)
        else:
            self._step_array(top, tok, emitted_items, completed_decls, faults)

    def _step_object(
        self,
        top: _ContainerFrame,
        tok: JsonToken,
        emitted_items: List[CustomsLineItem],
        completed_decls: List[DeclarationRecord],
        faults: List[AutomatonFault],
    ) -> None:
        if top.expect == "key_or_end":
            if tok.kind == TokenKind.RBRACE:
                self._close_object(top, tok, emitted_items, completed_decls, faults)
                return
            if tok.kind != TokenKind.STRING:
                self._trip_fault(
                    AutomatonErrorCode.DECL_SYNTAX_ERROR,
                    tok,
                    f"expected object key string or '}}', got {tok.kind.value}",
                    faults,
                )
                return
            key = str(tok.value)
            if self.config.reject_duplicate_keys and key in top.seen_keys:
                self._trip_fault(
                    AutomatonErrorCode.DECL_DUPLICATE_KEY,
                    tok,
                    f"duplicate JSON object key '{key}'",
                    faults,
                )
                return
            top.seen_keys.add(key)
            top.current_key = key
            top.expect = "colon"
            return

        if top.expect == "colon":
            if tok.kind != TokenKind.COLON:
                self._trip_fault(
                    AutomatonErrorCode.DECL_SYNTAX_ERROR,
                    tok,
                    f"expected ':' after key '{top.current_key}', got {tok.kind.value}",
                    faults,
                )
                return
            top.expect = "value"
            return

        if top.expect == "value":
            self._consume_value(top, tok, faults)
            return

        if top.expect == "comma_or_end":
            if tok.kind == TokenKind.COMMA:
                top.expect = "key_only"
                return
            if tok.kind == TokenKind.RBRACE:
                self._close_object(top, tok, emitted_items, completed_decls, faults)
                return
            self._trip_fault(
                AutomatonErrorCode.DECL_SYNTAX_ERROR,
                tok,
                f"expected ',' or '}}' in object, got {tok.kind.value}",
                faults,
            )
            return

        if top.expect == "key_only":
            if tok.kind != TokenKind.STRING:
                self._trip_fault(
                    AutomatonErrorCode.DECL_SYNTAX_ERROR,
                    tok,
                    f"expected object key after ',', got {tok.kind.value}",
                    faults,
                )
                return
            key = str(tok.value)
            if self.config.reject_duplicate_keys and key in top.seen_keys:
                self._trip_fault(
                    AutomatonErrorCode.DECL_DUPLICATE_KEY,
                    tok,
                    f"duplicate JSON object key '{key}'",
                    faults,
                )
                return
            top.seen_keys.add(key)
            top.current_key = key
            top.expect = "colon"

    def _step_array(
        self,
        top: _ContainerFrame,
        tok: JsonToken,
        emitted_items: List[CustomsLineItem],
        completed_decls: List[DeclarationRecord],
        faults: List[AutomatonFault],
    ) -> None:
        if top.expect == "value_or_end":
            if tok.kind == TokenKind.RBRACKET:
                self._stack.pop()
                self._mark_parent_value_done()
                return
            self._consume_value(top, tok, faults)
            return

        if top.expect == "comma_or_end":
            if tok.kind == TokenKind.COMMA:
                top.expect = "value_only"
                return
            if tok.kind == TokenKind.RBRACKET:
                self._stack.pop()
                self._mark_parent_value_done()
                return
            self._trip_fault(
                AutomatonErrorCode.DECL_SYNTAX_ERROR,
                tok,
                f"expected ',' or ']' in array, got {tok.kind.value}",
                faults,
            )
            return

        if top.expect == "value_only":
            self._consume_value(top, tok, faults)

    def _consume_value(
        self,
        top: _ContainerFrame,
        tok: JsonToken,
        faults: List[AutomatonFault],
    ) -> None:
        if tok.kind in (TokenKind.LBRACE, TokenKind.LBRACKET):
            next_depth = len(self._stack) + 1
            if next_depth > self.config.max_nesting_depth:
                self._trip_fault(
                    AutomatonErrorCode.DECL_DEPTH_EXCEEDED,
                    tok,
                    f"nesting depth {next_depth} exceeds max_nesting_depth {self.config.max_nesting_depth}",
                    faults,
                )
                return
            if tok.kind == TokenKind.LBRACE:
                is_item = top.kind == "array" and top.is_items_array
                self._stack.append(
                    _ContainerFrame(
                        kind="object",
                        expect="key_or_end",
                        byte_start=tok.byte_start,
                        cp_start=tok.cp_start,
                        parent_key=top.current_key,
                        is_line_item=is_item,
                    )
                )
            else:
                is_items = top.is_root_decl and top.current_key == "items"
                self._stack.append(
                    _ContainerFrame(
                        kind="array",
                        expect="value_or_end",
                        byte_start=tok.byte_start,
                        cp_start=tok.cp_start,
                        parent_key=top.current_key,
                        is_items_array=is_items,
                    )
                )
            return

        if tok.kind in (TokenKind.STRING, TokenKind.NUMBER, TokenKind.TRUE, TokenKind.FALSE, TokenKind.NULL):
            if top.kind == "object" and top.current_key is not None:
                if top.is_root_decl:
                    self._root_fields[top.current_key] = tok.value
                elif top.is_line_item:
                    top.fields[top.current_key] = tok.value
                    if tok.kind == TokenKind.STRING:
                        top.spans[top.current_key] = FieldSpan(
                            byte_start=tok.byte_start,
                            byte_end=tok.byte_end,
                            cp_start=tok.cp_start,
                            cp_end=tok.cp_end,
                            content_byte_start=tok.content_byte_start,
                            content_byte_end=tok.content_byte_end,
                            content_cp_start=tok.content_cp_start,
                            content_cp_end=tok.content_cp_end,
                        )
                top.current_key = None
            top.expect = "comma_or_end"
            return

        self._trip_fault(
            AutomatonErrorCode.DECL_SYNTAX_ERROR,
            tok,
            f"unexpected token {tok.kind.value} where JSON value was expected",
            faults,
        )

    def _close_object(
        self,
        top: _ContainerFrame,
        tok: JsonToken,
        emitted_items: List[CustomsLineItem],
        completed_decls: List[DeclarationRecord],
        faults: List[AutomatonFault],
    ) -> None:
        self._stack.pop()
        if top.is_line_item:
            item = self._build_line_item(top, tok, faults)
            if item is not None:
                self._root_items.append(item)
                emitted_items.append(item)
            self._mark_parent_value_done()
            return

        if top.is_root_decl:
            decl_id = str(self._root_fields.get("decl_id") or f"FRAME-{self._frame_index}")
            port = str(self._root_fields.get("port") or self.config.default_port or "UNKNOWN")
            currency = str(self._root_fields.get("currency") or "USD")
            consignee = str(self._root_fields.get("consignee") or "")
            tariff_version = str(
                self._root_fields.get("tariff_version") or self.config.default_tariff_version
            )
            total_value = sum((it.line_total for it in self._root_items), Decimal("0.00"))
            completed_decls.append(
                DeclarationRecord(
                    frame_index=self._frame_index,
                    decl_id=decl_id,
                    port=port,
                    currency=currency,
                    consignee=consignee,
                    tariff_version=tariff_version,
                    items=tuple(self._root_items),
                    total_value=total_value,
                    byte_start=self._root_byte_start,
                    byte_end=tok.byte_end,
                    cp_start=self._root_cp_start,
                    cp_end=tok.cp_end,
                )
            )
            self._root_fields = {}
            self._root_items = []
            self._completed_on_line = True
            return

        self._mark_parent_value_done()

    def _build_line_item(
        self,
        frame: _ContainerFrame,
        close_tok: JsonToken,
        faults: List[AutomatonFault],
    ) -> CustomsLineItem | None:
        hs_code = frame.fields.get("hs_code")
        origin = frame.fields.get("origin")
        if not isinstance(hs_code, str) or not hs_code.strip():
            faults.append(
                AutomatonFault(
                    code=AutomatonErrorCode.DECL_INVALID_ITEM,
                    frame_index=self._frame_index,
                    byte_start=frame.byte_start,
                    byte_end=close_tok.byte_end,
                    cp_start=frame.cp_start,
                    cp_end=close_tok.cp_end,
                    decl_id=self.current_decl_id(),
                    message="line item missing valid string 'hs_code'",
                )
            )
            return None
        if not isinstance(origin, str) or not origin.strip():
            faults.append(
                AutomatonFault(
                    code=AutomatonErrorCode.DECL_INVALID_ITEM,
                    frame_index=self._frame_index,
                    byte_start=frame.byte_start,
                    byte_end=close_tok.byte_end,
                    cp_start=frame.cp_start,
                    cp_end=close_tok.cp_end,
                    decl_id=self.current_decl_id(),
                    message="line item missing valid string 'origin'",
                )
            )
            return None

        raw_line_no = frame.fields.get("line_no", len(self._root_items) + 1)
        try:
            line_no = int(raw_line_no)
        except (TypeError, ValueError):
            line_no = len(self._root_items) + 1

        raw_qty = frame.fields.get("qty", 1)
        try:
            qty = int(raw_qty)
            if qty < 0:
                raise ValueError("negative qty")
        except (TypeError, ValueError):
            faults.append(
                AutomatonFault(
                    code=AutomatonErrorCode.DECL_INVALID_ITEM,
                    frame_index=self._frame_index,
                    byte_start=frame.byte_start,
                    byte_end=close_tok.byte_end,
                    cp_start=frame.cp_start,
                    cp_end=close_tok.cp_end,
                    decl_id=self.current_decl_id(),
                    message=f"line item {line_no} has invalid qty={raw_qty!r}",
                )
            )
            return None

        raw_unit = frame.fields.get("unit_value", "0.00")
        try:
            unit_value = Decimal(str(raw_unit))
            if unit_value < 0:
                raise InvalidOperation("negative value")
        except (InvalidOperation, ValueError):
            faults.append(
                AutomatonFault(
                    code=AutomatonErrorCode.DECL_INVALID_ITEM,
                    frame_index=self._frame_index,
                    byte_start=frame.byte_start,
                    byte_end=close_tok.byte_end,
                    cp_start=frame.cp_start,
                    cp_end=close_tok.cp_end,
                    decl_id=self.current_decl_id(),
                    message=f"line item {line_no} has invalid unit_value={raw_unit!r}",
                )
            )
            return None

        zero_span = FieldSpan(
            byte_start=frame.byte_start,
            byte_end=close_tok.byte_end,
            cp_start=frame.cp_start,
            cp_end=close_tok.cp_end,
            content_byte_start=frame.byte_start,
            content_byte_end=close_tok.byte_end,
            content_cp_start=frame.cp_start,
            content_cp_end=close_tok.cp_end,
        )
        decl_id = str(self._root_fields.get("decl_id") or f"FRAME-{self._frame_index}")
        port = str(self._root_fields.get("port") or self.config.default_port or "UNKNOWN")
        tariff_version = str(
            self._root_fields.get("tariff_version") or self.config.default_tariff_version
        )
        return CustomsLineItem(
            frame_index=self._frame_index,
            decl_id=decl_id,
            port=port,
            tariff_version=tariff_version,
            line_no=line_no,
            hs_code=hs_code.strip(),
            origin=origin.strip().upper(),
            description=str(frame.fields.get("description") or ""),
            qty=qty,
            unit_value=unit_value,
            line_total=(unit_value * Decimal(qty)).quantize(Decimal("0.01")),
            dual_use=bool(frame.fields.get("dual_use", False)),
            hs_span=frame.spans.get("hs_code", zero_span),
            origin_span=frame.spans.get("origin", zero_span),
            item_byte_start=frame.byte_start,
            item_byte_end=close_tok.byte_end,
            item_cp_start=frame.cp_start,
            item_cp_end=close_tok.cp_end,
        )

    def _mark_parent_value_done(self) -> None:
        if not self._stack:
            return
        parent = self._stack[-1]
        if parent.kind == "object":
            parent.current_key = None
        parent.expect = "comma_or_end"

    def _trip_fault(
        self,
        code: AutomatonErrorCode,
        tok: JsonToken,
        message: str,
        faults: List[AutomatonFault],
    ) -> None:
        faults.append(
            AutomatonFault(
                code=code,
                frame_index=self._frame_index,
                byte_start=tok.byte_start,
                byte_end=tok.byte_end,
                cp_start=tok.cp_start,
                cp_end=tok.cp_end,
                decl_id=self.current_decl_id(),
                message=message,
            )
        )
        self._stack.clear()
        self._root_fields.clear()
        self._root_items.clear()
        self._faulted_line = True
