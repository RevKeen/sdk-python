from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

import pytest
from pydantic import ValidationError

from revkeen import models
from revkeen._runtime.model import Model


class Sample(Model):
    at: Optional[datetime] = None
    status: Optional[models.CartSessionStatus] = None


def test_every_model_builds() -> None:
    names = dir(models)
    assert len(names) > 500
    for name in names:
        model = getattr(models, name)
        if not issubclass(model, Enum):
            assert model.model_rebuild(force=True, raise_errors=True)


def test_unknown_name() -> None:
    with pytest.raises(AttributeError):
        models.NoSuchModel


@pytest.mark.parametrize("value", ["2026-01-02T03:04:05", "2026-01-02", 1700000000, "soon"])
def test_timestamp_needs_an_offset(value: Any) -> None:
    with pytest.raises(ValidationError):
        Sample.model_validate({"at": value})


def test_timestamp() -> None:
    parsed = Sample.model_validate({"at": "2026-01-02T03:04:05+01:00"})
    assert parsed.at == datetime(2026, 1, 2, 2, 4, 5, tzinfo=timezone.utc)


def test_values_and_fields_added_later_are_kept() -> None:
    raw = {"status": "held", "new_field": {"a": 1}}
    parsed = Sample.model_validate(raw)
    assert parsed.status == "held"
    assert parsed.status is not None and parsed.status.value == "held"
    assert parsed.model_dump(mode="json", exclude_unset=True) == raw
    assert Sample.model_validate({"status": "open"}).status is models.CartSessionStatus.OPEN


def test_payment_request_is_chosen_by_mode() -> None:
    with pytest.raises(ValidationError):
        models.PayInvoiceRequest.model_validate({"mode": "other"})


def test_nullable_free_form_object() -> None:
    cart = models.CartSession.model_construct()
    cart.metadata = None
    assert cart.metadata is None
    with pytest.raises(ValidationError):
        cart.id = None
