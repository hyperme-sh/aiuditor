"""Review entry for the packaged AIuditor store migration."""
from pathlib import Path
from runpy import run_path

_source = Path(__file__).resolve().parents[3] / 'src/aiuditor_service/migration_bundle/versions'
_migration = run_path(str(_source / '0073_local_store.py'))
revision = _migration['revision']
down_revision = _migration['down_revision']
branch_labels = _migration['branch_labels']
depends_on = _migration['depends_on']
upgrade = _migration['upgrade']
downgrade = _migration['downgrade']
