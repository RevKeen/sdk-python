from __future__ import annotations

from itertools import islice
from types import SimpleNamespace as Page
from typing import Any, Dict, List

import pytest
from conftest import API, Reply

from revkeen import RevKeen, RevKeenConfigurationError, RevKeenPaginationStallError, paginate


def items(*ids: int) -> List[Any]:
    return [Page(id=str(number)) for number in ids]


def test_cursor() -> None:
    calls: List[Dict[str, Any]] = []

    def list_events(*, limit: Any = None, starting_after: Any = None) -> Any:
        calls.append({"limit": limit, "starting_after": starting_after})
        if starting_after is None:
            return Page(data=items(1, 2), has_more=True)
        return Page(data=items(3), has_more=False)

    found = paginate(list_events, limit=2)
    assert calls == []
    assert next(found).id == "1"
    assert len(calls) == 1
    assert [item.id for item in found] == ["2", "3"]
    assert calls[1] == {"limit": 2, "starting_after": "2"}


@pytest.mark.parametrize("reports_total", [True, False])
def test_offset(reports_total: bool) -> None:
    offsets: List[int] = []

    def list_customers(*, offset: Any = None) -> Any:
        offsets.append(offset)
        page = Page(data=items(*range(5))[offset : offset + 2])
        if reports_total:
            page.pagination = Page(limit=2, offset=offset, total=5)
        return page

    assert [item.id for item in paginate(list_customers)] == ["0", "1", "2", "3", "4"]
    # Without a total, only an empty page shows that the list has ended.
    assert offsets == ([0, 2, 4] if reports_total else [0, 2, 4, 5])


def test_page_number() -> None:
    def list_products(*, page: Any = None) -> Any:
        return Page(data=items(page), pagination=Page(page=page, limit=1, total=4, total_pages=4))

    assert [item.id for item in paginate(list_products, page=2)] == ["2", "3", "4"]


def test_a_cursor_that_does_not_move_is_an_error() -> None:
    def list_events(*, starting_after: Any = None) -> Any:
        return Page(data=items(1), has_more=True)

    with pytest.raises(RevKeenPaginationStallError):
        list(islice(paginate(list_events), 5))


def test_method_without_pages(client: RevKeen) -> None:
    with pytest.raises(RevKeenConfigurationError):
        paginate(client.refunds.get, "txn_1")


def test_with_a_real_method(client: RevKeen, api: API) -> None:
    api.reply(Reply(body={"object": "list", "data": [], "has_more": False, "url": "/v2/events"}))
    assert list(paginate(client.events.list, limit=10)) == []
    assert api.received[0].query == {"limit": "10"}
