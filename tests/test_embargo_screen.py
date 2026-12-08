"""Unit tests for embargo_screen early-halt vs full-buffer screening and version enforcement."""

from __future__ import annotations

from decimal import Decimal
import unittest

from customs_decl_stream.customs_journal.contracts import TariffRuleSet
from customs_decl_stream.decl_automaton.contracts import CustomsLineItem, DeclarationRecord, FieldSpan
from customs_decl_stream.embargo_screen import (
    EmbargoReason,
    EmbargoScreenService,
    ScreenConfig,
    ScreenVerdict,
    ScreeningMode,
)


def _span(start: int, end: int) -> FieldSpan:
    return FieldSpan(start, end, start, end, start + 1, end - 1, start + 1, end - 1)


def _make_item(
    *,
    line_no: int = 1,
    hs_code: str = "85044019",
    origin: str = "JP",
    qty: int = 10,
    unit_value: str = "50.00",
    dual_use: bool = False,
    tariff_version: str = "TARIFF-R1",
) -> CustomsLineItem:
    uv = Decimal(unit_value)
    return CustomsLineItem(
        frame_index=0,
        decl_id="DECL-001",
        port="CNSHA",
        tariff_version=tariff_version,
        line_no=line_no,
        hs_code=hs_code,
        origin=origin,
        description="test-item",
        qty=qty,
        unit_value=uv,
        line_total=(uv * Decimal(qty)).quantize(Decimal("0.01")),
        dual_use=dual_use,
        hs_span=_span(10, 20),
        origin_span=_span(30, 34),
        item_byte_start=0,
        item_byte_end=60,
        item_cp_start=0,
        item_cp_end=60,
    )


def _ruleset(version: str = "TARIFF-R1") -> TariffRuleSet:
    return TariffRuleSet(
        version=version,
        revision=1,
        embargo_hs_prefixes=("9301", "2844"),
        sanctioned_origins=("KP", "IR", "SY"),
        dual_use_hs_prefixes=("854231",),
        dual_use_value_threshold_usd=Decimal("25000.00"),
    )


class TestEmbargoScreen(unittest.TestCase):
    def test_early_halt_triggers_immediately_on_embargo_hs_prefix(self) -> None:
        svc = EmbargoScreenService(ScreenConfig(mode=ScreeningMode.EARLY_HALT, strict_version_match=True))
        item = _make_item(hs_code="93019000", origin="US")
        dec = svc.screen_item(item, session_id="S1", active_ruleset=_ruleset(), session_tariff_version="TARIFF-R1")

        self.assertEqual(dec.verdict, ScreenVerdict.EMBARGO_HALT)
        self.assertTrue(dec.should_halt_stream)
        self.assertEqual(dec.reason, EmbargoReason.EMBARGO_HS_PREFIX)
        self.assertIsNotNone(dec.receipt)
        self.assertTrue(dec.receipt.early_halted)
        self.assertEqual(dec.receipt.hs_span, item.hs_span)
        self.assertEqual(dec.receipt.origin_span, item.origin_span)

    def test_full_buffer_collects_multiple_hits_until_declaration_finalization(self) -> None:
        svc = EmbargoScreenService(ScreenConfig(mode=ScreeningMode.FULL_BUFFER, strict_version_match=True))
        rs = _ruleset()
        i1 = _make_item(line_no=1, hs_code="85044019", origin="KP")
        i2 = _make_item(line_no=2, hs_code="28441000", origin="DE")

        d1 = svc.screen_item(i1, session_id="S2", active_ruleset=rs, session_tariff_version="TARIFF-R1")
        d2 = svc.screen_item(i2, session_id="S2", active_ruleset=rs, session_tariff_version="TARIFF-R1")
        self.assertFalse(d1.should_halt_stream)
        self.assertFalse(d2.should_halt_stream)
        self.assertEqual(d1.verdict, ScreenVerdict.EMBARGO_HOLD)
        self.assertEqual(d2.verdict, ScreenVerdict.EMBARGO_HOLD)

        decl = DeclarationRecord(
            frame_index=0,
            decl_id="DECL-001",
            port="CNSHA",
            currency="USD",
            consignee="C",
            tariff_version="TARIFF-R1",
            items=(i1, i2),
            total_value=i1.line_total + i2.line_total,
            byte_start=0,
            byte_end=120,
            cp_start=0,
            cp_end=120,
        )
        summary = svc.finalize_declaration(decl, session_id="S2", active_ruleset=rs)
        self.assertEqual(summary.verdict, ScreenVerdict.EMBARGO_HOLD)
        self.assertEqual(len(summary.matched_receipts), 2)
        self.assertEqual(
            {r.reason for r in summary.matched_receipts},
            {EmbargoReason.SANCTIONED_ORIGIN, EmbargoReason.EMBARGO_HS_PREFIX},
        )

    def test_dual_use_threshold_boundary_allows_below_and_halts_at_threshold(self) -> None:
        svc = EmbargoScreenService(ScreenConfig(mode=ScreeningMode.EARLY_HALT))
        rs = _ruleset()

        below = _make_item(hs_code="85423190", origin="KR", qty=100, unit_value="249.99", dual_use=True)
        d_below = svc.screen_item(below, session_id="S3", active_ruleset=rs, session_tariff_version="TARIFF-R1")
        self.assertEqual(d_below.verdict, ScreenVerdict.ALLOW)
        self.assertFalse(d_below.should_halt_stream)

        at_limit = _make_item(hs_code="85423190", origin="KR", qty=100, unit_value="250.00", dual_use=True)
        d_limit = svc.screen_item(at_limit, session_id="S3", active_ruleset=rs, session_tariff_version="TARIFF-R1")
        self.assertEqual(d_limit.verdict, ScreenVerdict.EMBARGO_HALT)
        self.assertEqual(d_limit.reason, EmbargoReason.DUAL_USE_THRESHOLD)
        self.assertTrue(d_limit.should_halt_stream)

    def test_stale_tariff_version_rejected_under_strict_mode(self) -> None:
        svc = EmbargoScreenService(ScreenConfig(mode=ScreeningMode.EARLY_HALT, strict_version_match=True))
        rs_v2 = _ruleset(version="TARIFF-R2")
        stale_item = _make_item(hs_code="85044019", origin="JP", tariff_version="TARIFF-R1")

        dec = svc.screen_item(
            stale_item,
            session_id="S4",
            active_ruleset=rs_v2,
            session_tariff_version="TARIFF-R1",
        )
        self.assertEqual(dec.verdict, ScreenVerdict.STALE_VERSION)
        self.assertEqual(dec.reason, EmbargoReason.STALE_TARIFF_VERSION)
        self.assertFalse(dec.should_halt_stream)
        self.assertEqual(svc.metrics()["stale_rejections"], 1)

    def test_relaxed_version_mode_allows_older_item_screening(self) -> None:
        svc = EmbargoScreenService(ScreenConfig(mode=ScreeningMode.EARLY_HALT, strict_version_match=False))
        rs_v2 = _ruleset(version="TARIFF-R2")
        old_item = _make_item(hs_code="85044019", origin="DE", tariff_version="TARIFF-R1")

        dec = svc.screen_item(old_item, session_id="S5", active_ruleset=rs_v2, session_tariff_version="TARIFF-R1")
        self.assertEqual(dec.verdict, ScreenVerdict.ALLOW)

    def test_discard_frame_buffer_clears_partial_receipts(self) -> None:
        svc = EmbargoScreenService(ScreenConfig(mode=ScreeningMode.FULL_BUFFER))
        rs = _ruleset()
        bad_item = _make_item(hs_code="93010000", origin="US")
        svc.screen_item(bad_item, session_id="S6", active_ruleset=rs, session_tariff_version="TARIFF-R1")
        self.assertEqual(svc.metrics()["buffered_frames"], 1)

        discarded = svc.discard_frame_buffer("S6", 0)
        self.assertEqual(len(discarded), 1)
        self.assertEqual(svc.metrics()["buffered_frames"], 0)


if __name__ == "__main__":
    unittest.main()
