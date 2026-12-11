"""Load netbox_catalyst_center/autosync_logic.py directly so tests don't import NetBox."""

import importlib.util
from pathlib import Path

import pytest

LOGIC_PATH = Path(__file__).resolve().parent.parent / "netbox_catalyst_center" / "autosync_logic.py"


@pytest.fixture(scope="session")
def logic():
    spec = importlib.util.spec_from_file_location("autosync_logic", LOGIC_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
