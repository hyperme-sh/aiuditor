from pathlib import Path

from aiuditor_service import schema_startup


def test_content_review_cache_migration_enforces_tenant_rls():
    paths = [schema_startup.ROOT / 'versions/0072_content_review_cache.py']
    repo_copy = (
        Path(__file__).resolve().parents[1] / 'migrations/aiuditor/versions/0072_content_review_cache.py'
    )
    if repo_copy.is_file():
        paths.append(repo_copy)
    for path in paths:
        text = path.read_text()
        assert 'ENABLE ROW LEVEL SECURITY' in text
        assert 'FORCE ROW LEVEL SECURITY' in text
        assert 'CREATE POLICY tenant_isolation ON aiuditor_content_reviews' in text
        assert "current_setting('app.current_tenant_id'" in text