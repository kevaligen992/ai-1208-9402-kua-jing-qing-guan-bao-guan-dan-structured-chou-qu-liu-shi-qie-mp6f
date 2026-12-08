"""Policy screening service supporting early-halt interception and version checks."""

from __future__ import annotations

from decimal import Decimal
import hashlib
from typing import Dict, List, Tuple

from customs_decl_stream.customs_journal.contracts import TariffRuleSet
from customs_decl_stream.decl_automaton.contracts import CustomsLineItem, DeclarationRecord

from .contracts import (
    DeclarationScreenSummary,
    EmbargoReason,
    EmbargoReceipt,
    ItemScreenDecision,
    ScreenConfig,
    ScreenVerdict,
    ScreeningMode,
)


class EmbargoScreenService:
    """Screens streaming customs line items against active versioned tariff rules."""

    def __init__(self, config: ScreenConfig | None = None) -> None:
        self.config = config or ScreenConfig()
        self._buffered_receipts: Dict[Tuple[str, int], List[EmbargoReceipt]] = {}
        self._buffered_stale: Dict[Tuple[str, int], int] = {}
        self._screened_items: int = 0
        self._halted_count: int = 0
        self._stale_rejections: int = 0

    def screen_item(
        self,
        item: CustomsLineItem,
        *,
        session_id: str,
        active_ruleset: TariffRuleSet,
        session_tariff_version: str | None = None,
        mode: ScreeningMode | None = None,
        strict_version_match: bool | None = None,
    ) -> ItemScreenDecision:
        """Evaluate a single line item immediately upon closing in the stream."""
        self._screened_items += 1
        effective_mode = mode or self.config.mode
        strict = self.config.strict_version_match if strict_version_match is None else strict_version_match
        item_version = item.tariff_version or session_tariff_version or active_ruleset.version

        if strict and (
            item_version != active_ruleset.version
            or (session_tariff_version is not None and session_tariff_version != active_ruleset.version)
        ):
            self._stale_rejections += 1
            key = (session_id, item.frame_index)
            self._buffered_stale[key] = self._buffered_stale.get(key, 0) + 1
            return ItemScreenDecision(
                verdict=ScreenVerdict.STALE_VERSION,
                should_halt_stream=False,
                reason=EmbargoReason.STALE_TARIFF_VERSION,
                detail=(
                    f"item/session tariff version '{item_version}' (session='{session_tariff_version}') "
                    f"does not match active tariff version '{active_ruleset.version}'"
                ),
                receipt=None,
                expected_tariff_version=active_ruleset.version,
                item_tariff_version=item_version,
            )

        reason, matched_rule = self._match_rules(item, active_ruleset)
        if reason == EmbargoReason.NONE:
            return ItemScreenDecision(
                verdict=ScreenVerdict.ALLOW,
                should_halt_stream=False,
                reason=EmbargoReason.NONE,
                detail="cleared",
                receipt=None,
                expected_tariff_version=active_ruleset.version,
                item_tariff_version=item_version,
            )

        early_halted = effective_mode == ScreeningMode.EARLY_HALT
        receipt = self._build_receipt(
            item=item,
            session_id=session_id,
            reason=reason,
            matched_rule=matched_rule,
            tariff_version=active_ruleset.version,
            early_halted=early_halted,
        )
        key = (session_id, item.frame_index)
        self._buffered_receipts.setdefault(key, []).append(receipt)

        if early_halted:
            self._halted_count += 1
            return ItemScreenDecision(
                verdict=ScreenVerdict.EMBARGO_HALT,
                should_halt_stream=True,
                reason=reason,
                detail=f"early-halt embargo interception ({matched_rule}) on HS={item.hs_code} origin={item.origin}",
                receipt=receipt,
                expected_tariff_version=active_ruleset.version,
                item_tariff_version=item_version,
            )

        return ItemScreenDecision(
            verdict=ScreenVerdict.EMBARGO_HOLD,
            should_halt_stream=False,
            reason=reason,
            detail=f"buffered embargo match ({matched_rule}) on HS={item.hs_code} origin={item.origin}",
            receipt=receipt,
            expected_tariff_version=active_ruleset.version,
            item_tariff_version=item_version,
        )

    def finalize_declaration(
        self,
        declaration: DeclarationRecord,
        *,
        session_id: str,
        active_ruleset: TariffRuleSet,
    ) -> DeclarationScreenSummary:
        """Consume buffered item verdicts when a declaration envelope completes."""
        key = (session_id, declaration.frame_index)
        receipts = tuple(self._buffered_receipts.pop(key, ()))
        stale_hits = self._buffered_stale.pop(key, 0)

        if stale_hits > 0:
            verdict = ScreenVerdict.STALE_VERSION
        elif receipts:
            verdict = (
                ScreenVerdict.EMBARGO_HALT
                if any(r.early_halted for r in receipts)
                else ScreenVerdict.EMBARGO_HOLD
            )
        else:
            verdict = ScreenVerdict.ALLOW

        return DeclarationScreenSummary(
            decl_id=declaration.decl_id,
            frame_index=declaration.frame_index,
            verdict=verdict,
            tariff_version=declaration.tariff_version or active_ruleset.version,
            item_count=len(declaration.items),
            matched_receipts=receipts,
            total_value_usd=declaration.total_value,
        )

    def discard_frame_buffer(self, session_id: str, frame_index: int) -> List[EmbargoReceipt]:
        key = (session_id, frame_index)
        self._buffered_stale.pop(key, None)
        return self._buffered_receipts.pop(key, [])

    def metrics(self) -> Dict[str, int]:
        return {
            "screened_items": self._screened_items,
            "halted_count": self._halted_count,
            "stale_rejections": self._stale_rejections,
            "buffered_frames": len(self._buffered_receipts),
        }

    @staticmethod
    def _match_rules(item: CustomsLineItem, ruleset: TariffRuleSet) -> Tuple[EmbargoReason, str]:
        hs = item.hs_code.replace(".", "").strip()
        origin = item.origin.strip().upper()

        for prefix in ruleset.embargo_hs_prefixes:
            if hs.startswith(prefix):
                return EmbargoReason.EMBARGO_HS_PREFIX, f"hs_prefix:{prefix}"

        if origin in ruleset.sanctioned_origins:
            return EmbargoReason.SANCTIONED_ORIGIN, f"sanctioned_origin:{origin}"

        matches_dual_prefix = any(hs.startswith(prefix) for prefix in ruleset.dual_use_hs_prefixes)
        if (item.dual_use or matches_dual_prefix) and item.line_total >= ruleset.dual_use_value_threshold_usd:
            rule_tag = (
                f"dual_use_prefix_and_value>={ruleset.dual_use_value_threshold_usd}"
                if matches_dual_prefix
                else f"dual_use_flag_and_value>={ruleset.dual_use_value_threshold_usd}"
            )
            return EmbargoReason.DUAL_USE_THRESHOLD, rule_tag

        return EmbargoReason.NONE, ""

    @staticmethod
    def _build_receipt(
        *,
        item: CustomsLineItem,
        session_id: str,
        reason: EmbargoReason,
        matched_rule: str,
        tariff_version: str,
        early_halted: bool,
    ) -> EmbargoReceipt:
        raw_key = (
            f"{session_id}:{item.decl_id}:{item.frame_index}:{item.line_no}:"
            f"{item.hs_code}:{item.origin}:{reason.value}:{tariff_version}"
        )
        digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:14]
        return EmbargoReceipt(
            receipt_id=f"EMB-{digest}",
            session_id=session_id,
            decl_id=item.decl_id,
            frame_index=item.frame_index,
            line_no=item.line_no,
            hs_code=item.hs_code,
            origin=item.origin,
            line_total=item.line_total,
            reason=reason,
            matched_rule=matched_rule,
            tariff_version=tariff_version,
            hs_span=item.hs_span,
            origin_span=item.origin_span,
            early_halted=early_halted,
        )
