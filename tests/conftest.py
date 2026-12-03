from __future__ import annotations

import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).parent))

from fake_api import BASE, KEY, FakeApi  # noqa: E402

from humanless import AsyncHumanless, Humanless  # noqa: E402


@pytest.fixture
def api() -> FakeApi:
    return FakeApi()


@pytest.fixture
def hl(api: FakeApi) -> Humanless:
    return Humanless(KEY, base_url=BASE, http_client=httpx.Client(transport=api.transport()))


@pytest.fixture
def ahl(api: FakeApi) -> AsyncHumanless:
    return AsyncHumanless(KEY, base_url=BASE, http_client=httpx.AsyncClient(transport=api.async_transport()))
