"""Base classes for the generated models."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Callable

from pydantic import (
    BaseModel,
    ConfigDict,
    ValidatorFunctionWrapHandler,
    field_validator,
)


class Model(BaseModel):
    """Fields the API adds after this release are kept in ``model_extra``."""

    model_config = ConfigDict(
        extra="allow",
        validate_by_name=True,
        validate_by_alias=True,
        validate_assignment=True,
        protected_namespaces=(),
        defer_build=True,
    )

    @field_validator("*", mode="wrap")
    @classmethod
    def _require_rfc3339(cls, value: Any, handler: ValidatorFunctionWrapHandler) -> Any:
        parsed = handler(value)
        if isinstance(parsed, datetime):
            if not isinstance(value, (str, datetime)):
                raise ValueError("must be an RFC 3339 timestamp")
            if parsed.tzinfo is None:
                raise ValueError("must include a UTC offset")
        return parsed


class OpenEnum(Enum):
    """An enum that accepts values it does not list, so a new API value is not an error."""

    @classmethod
    def _missing_(cls, value: object) -> Any:
        if not isinstance(value, str):
            return None
        member = str.__new__(cls, value)  # type: ignore[type-var]
        member._name_ = value
        member._value_ = value
        return member


def discriminate_by(property_name: str) -> Callable[[Any], Any]:
    """Read a union's discriminator from a mapping or a model."""

    def read(value: Any) -> Any:
        if isinstance(value, dict):
            return value.get(property_name)
        return getattr(value, property_name, None)

    return read
