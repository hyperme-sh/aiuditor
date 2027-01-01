"""One outbound batch per invocation on a dedicated TEST worker."""

import asyncio
import os
from pathlib import Path

from aiuditor_service.outbound import Enrollment, run_once
from aiuditor_service.schema_startup import _engine


def main():
    config = os.getenv("AIUDITOR_TEST_OUTBOUND_ENROLLMENT")
    if not config:
        return
    grant = Enrollment.model_validate_json(Path(config).read_bytes())
    engine = _engine(os.environ["DATABASE_URL"])
    try:
        asyncio.run(run_once(engine, grant))
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
