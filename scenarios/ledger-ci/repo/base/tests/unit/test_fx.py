from decimal import Decimal

from ledger.fx import format_minor, to_usd_minor

UNITS = {"USD": 2, "EUR": 2, "GBP": 2, "JPY": 0}


def test_usd_identity():
    assert to_usd_minor(12345, "USD", Decimal(1), UNITS) == 12345


def test_eur_to_usd():
    assert to_usd_minor(10000, "EUR", Decimal("1.0834"), UNITS) == 10834


def test_jpy_has_no_minor_units():
    # 1500 JPY at 0.006712 USD/JPY = 10.068 USD -> 1007 cents
    assert to_usd_minor(1500, "JPY", Decimal("0.006712"), UNITS) == 1007


def test_bankers_rounding():
    assert to_usd_minor(5, "EUR", Decimal("0.5"), UNITS) == 2  # 2.5 -> 2
    assert to_usd_minor(7, "EUR", Decimal("0.5"), UNITS) == 4  # 3.5 -> 4


def test_format_minor():
    assert format_minor(123456, 2) == "1,234.56"
    assert format_minor(-5, 2) == "-0.05"
    assert format_minor(1500, 0) == "1,500"
