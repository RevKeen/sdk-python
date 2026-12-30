from __future__ import annotations

import inspect
from typing import Any, Callable, Dict, Iterator

from .errors import RevKeenConfigurationError, RevKeenError


class RevKeenPaginationStallError(RevKeenError):
    """A page pointed back to one that was already read."""


def paginate(list_method: Callable[..., Any], *args: Any, **params: Any) -> Iterator[Any]:
    """Yield every item from a list method, fetching each page when it is needed.

    ``for customer in paginate(client.customers.list, limit=100): ...``
    """
    accepted = inspect.signature(list_method).parameters
    for state_name in ("starting_after", "offset", "page"):
        if state_name in accepted:
            return _pages(list_method, args, params, state_name)
    raise RevKeenConfigurationError("This method does not return pages.")


def _pages(
    list_method: Callable[..., Any], args: Any, params: Dict[str, Any], state_name: str
) -> Iterator[Any]:
    state: Any = params.get(state_name)
    if state is None and state_name != "starting_after":
        state = 1 if state_name == "page" else 0
    seen = {state}
    while True:
        page = list_method(*args, **{**params, state_name: state})
        items = page.data
        yield from items
        if not items or not _has_more(page):
            return
        if state_name == "starting_after":
            state = items[-1].id
        elif state_name == "page":
            state += 1
        else:
            state += len(items)
        if state in seen:
            raise RevKeenPaginationStallError(f"{state_name}={state} was already read.")
        seen.add(state)


def _has_more(page: Any) -> bool:
    """False only when the page says it is the last. Otherwise the next page is read,
    and an empty one ends the list."""
    if getattr(page, "has_more", None) is not None:
        return bool(page.has_more)
    summary: Any = getattr(page, "meta", None) or getattr(page, "pagination", None)
    if getattr(summary, "has_more", None) is not None:
        return bool(summary.has_more)
    total = getattr(summary, "total", None)
    offset = getattr(summary, "offset", None)
    if total is not None and offset is not None:
        return bool(offset + len(page.data) < total)
    total_pages = getattr(summary, "total_pages", None)
    if total_pages is not None:
        return bool(summary.page < total_pages)
    return True
