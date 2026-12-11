"""Local client limits for deployments behind a transaction pooler."""
import os


def transaction_pooling():
    return os.environ.get("AIUDITOR_DATABASE_POOL_MODE") == "transaction"


def client_limits(size):
    return {"pool_size": size, "max_overflow": 0} if transaction_pooling() else {}
