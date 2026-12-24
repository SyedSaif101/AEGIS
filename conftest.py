"""Repository-wide pytest configuration.

Temporary test files go to `<repository>/.pytest_tmp` (gitignored) instead of a machine-specific drive, whatever the current
directory. pytest empties this directory at the start of each run. An explicit `--basetemp` on the command line still wins.
"""
from __future__ import annotations

import pytest


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config: pytest.Config) -> None:
    if not config.option.basetemp:
        config.option.basetemp = str(config.rootpath / ".pytest_tmp")
