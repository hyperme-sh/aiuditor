"""One outbound batch per invocation on a dedicated TEST worker."""

import asyncio
import os

from pydantic import ValidationError

from aiuditor_service.outbound import Enrollment, run_once
from aiuditor_service.schema_startup import _engine

PREFIX = "AIUDITOR_TEST_OUTBOUND_"


def required(name):
    value = os.getenv(name, "").strip()
    if not value:
        raise ValueError(f"Missing or empty setting {name}")
    return value


def enrollment():
    if PREFIX + "HOST" not in os.environ:
        return None
    values = {
        field: required(PREFIX + field.upper())
        for field in ("host", "tenant", "instance", "purposes", "token")
    }
    values["purposes"] = [item.strip() for item in values["purposes"].split(",")]
    try:
        return Enrollment.model_validate(values)
    except ValidationError as error:
        field = error.errors(include_input=False)[0]["loc"][0]
        raise ValueError(f"Invalid setting {PREFIX}{field.upper()}") from None


def main():
    grant = enrollment()
    if grant is None:
        return
    engine = _engine(required("DATABASE_URL"))
    try:
        asyncio.run(run_once(engine, grant))
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
