from uuid import uuid4

import pytest

from aiuditor_service.compose_config import validate


def settings():
    return dict(DATABASE_URL="postgresql+psycopg://aiuditor_runtime:fixture@postgres:5432/aiuditor",
                MARKETPLACE_TENANT_ID=str(uuid4()), AIUDITOR_ROLE="operator",
                AIUDITOR_INTERNAL_TOKEN="fixture")


def test_reports_all_settings_without_values():
    for env in ({}, dict.fromkeys(settings(), ""), dict.fromkeys(settings(), "invalid value")):
        with pytest.raises(SystemExit) as exc:
            validate(env)
        assert str(exc.value).split(": ")[1].split(", ") == list(settings())
        assert "invalid value" not in str(exc.value)


@pytest.mark.parametrize("target", ["plane", "postgres", "keycloak", "aiuditor?dbname=plane"])
def test_refuses_other_databases(target):
    env = settings()
    env["DATABASE_URL"] = env["DATABASE_URL"].rsplit("/", 1)[0] + "/" + target
    with pytest.raises(SystemExit, match="DATABASE_URL") as exc:
        validate(env)
    assert "fixture" not in str(exc.value)


def test_default_and_federated_configuration():
    env = settings()
    validate(env)
    del env["AIUDITOR_INTERNAL_TOKEN"]
    env["AIUDITOR_CONTROL_PLANE_TOKENS"] = '{"private":"fixture"}'
    validate(env)
    env["AIUDITOR_CONTROL_PLANE_TOKENS"] = '{"private":""}'
    with pytest.raises(SystemExit, match="AIUDITOR_CONTROL_PLANE_TOKENS"):
        validate(env)
