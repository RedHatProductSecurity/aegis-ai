import base64
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from osidb_bindings.bindings.python_client.types import UNSET

from aegis_ai.toolsets.tools.osidb import osidb_bearer

# The generated flaws-list operation every flaws-list test patches. The
# bearer session calls its sync_detailed entry point so it can check the
# HTTP status; the plain sync() collapses every non-200 into None, which is
# indistinguishable from "no results".
_FLAWS_LIST_SYNC_DETAILED = (
    "aegis_ai.toolsets.tools.osidb.osidb_bearer.osidb_api"
    ".osidb_api_v2_flaws_list.sync_detailed"
)


def _ok_page(results, *, next_=UNSET, count=0):
    """A successful flaws-list page as sync_detailed returns it: the HTTP
    status the bearer session must check, plus the parsed list body."""
    return SimpleNamespace(
        status_code=200,
        parsed=SimpleNamespace(results=results, next_=next_, count=count),
    )


def _failed_page(status_code):
    """A failed flaws-list answer: sync_detailed still returns an object,
    but an unexpected status leaves the parsed body None -- the shape the
    bearer session must never mistake for an empty result list."""
    return SimpleNamespace(status_code=status_code, parsed=None)


def test_bearer_session_forwards_token_and_normalizes_filters(mocker):
    """The session authenticates every flaws-list query with the bearer
    token and forwards Django-style filters, normalized to the generated
    client's flattened list kwargs."""
    flaw = MagicMock()
    list_call = mocker.patch(
        _FLAWS_LIST_SYNC_DETAILED,
        return_value=_ok_page([flaw]),
    )

    session = osidb_bearer.BearerOSIDBSession(
        "https://osidb.example.com/", "user-access-token"
    )
    result = list(
        session.flaws.retrieve_list_iterator(
            workflow_state="DONE",
            include_fields="cve_id,updated_dt",
            components="kernel",
            cve_id__isempty=False,
        )
    )

    assert result == [flaw]
    assert session.flaws._client.get_headers()["Authorization"] == (
        "Bearer user-access-token"
    )
    assert list_call.call_args.kwargs["client"] is session.flaws._client
    assert list_call.call_args.kwargs["workflow_state"] == ["DONE"]
    assert list_call.call_args.kwargs["include_fields"] == ["cve_id", "updated_dt"]
    assert list_call.call_args.kwargs["components"] == ["kernel"]
    assert list_call.call_args.kwargs["cve_id_isempty"] is False


def test_bearer_session_follows_pagination(mocker):
    """A page carrying a next link is followed with a growing offset until
    a page without one ends the iteration."""
    flaws = [MagicMock(), MagicMock(), MagicMock()]
    list_call = mocker.patch(
        _FLAWS_LIST_SYNC_DETAILED,
        side_effect=[
            _ok_page(flaws[:2], next_="next-page"),
            _ok_page(flaws[2:]),
        ],
    )

    session = osidb_bearer.BearerOSIDBSession(
        "https://osidb.example.com", "user-access-token"
    )

    assert list(session.flaws.retrieve_list_iterator(limit=2)) == flaws
    assert list_call.call_args_list[1].kwargs["offset"] == 2


def test_bearer_session_iterator_raises_when_a_page_answers_non_200(mocker):
    """A non-200 page mid-pagination raises OSIDBUnexpectedStatus instead
    of silently ending the iterator: flaws already yielded may have been
    consumed, but the caller always learns the list was truncated rather
    than mistaking it for the complete result."""
    flaws = [MagicMock(), MagicMock(), MagicMock()]
    mocker.patch(
        _FLAWS_LIST_SYNC_DETAILED,
        side_effect=[
            _ok_page(flaws[:2], next_="next-page"),
            _failed_page(503),
        ],
    )

    session = osidb_bearer.BearerOSIDBSession(
        "https://osidb.example.com", "user-access-token"
    )
    iterator = session.flaws.retrieve_list_iterator(limit=2)
    assert [next(iterator), next(iterator)] == flaws[:2]
    with pytest.raises(osidb_bearer.OSIDBUnexpectedStatus) as excinfo:
        next(iterator)
    # The failing status is named in the message, and the OSError base is
    # what the web layer's guarded_osidb_call maps to a retryable 503.
    assert "503" in str(excinfo.value)
    assert isinstance(excinfo.value, OSError)


def test_bearer_session_iterator_raises_on_non_200_first_page(mocker):
    """A non-200 on the very first page (e.g. an expired token's 401)
    raises immediately rather than masquerading as an empty flaw list --
    the pre-fix behavior served zero results as a complete answer."""
    mocker.patch(
        _FLAWS_LIST_SYNC_DETAILED,
        return_value=_failed_page(401),
    )

    session = osidb_bearer.BearerOSIDBSession(
        "https://osidb.example.com", "user-access-token"
    )
    with pytest.raises(osidb_bearer.OSIDBUnexpectedStatus):
        list(session.flaws.retrieve_list_iterator())


def test_bearer_session_iterator_raises_on_200_with_no_parsed_body(mocker):
    """A 200 whose parsed body is None (the generated client's shape for an
    undocumented response) raises too: it is indistinguishable from a
    failed request, never from "no results"."""
    mocker.patch(
        _FLAWS_LIST_SYNC_DETAILED,
        return_value=SimpleNamespace(status_code=200, parsed=None),
    )

    session = osidb_bearer.BearerOSIDBSession(
        "https://osidb.example.com", "user-access-token"
    )
    with pytest.raises(osidb_bearer.OSIDBUnexpectedStatus):
        list(session.flaws.retrieve_list_iterator())


def test_bearer_session_count_sends_one_limit_1_query(mocker):
    """flaws.count() answers the KPI engine's deletion-detection query with
    one cheap page: the server's total count, not the (empty) results."""
    count_call = mocker.patch(
        _FLAWS_LIST_SYNC_DETAILED,
        return_value=_ok_page([], count=721),
    )

    session = osidb_bearer.BearerOSIDBSession(
        "https://osidb.example.com/", "user-access-token"
    )
    assert session.flaws.count(workflow_state="DONE", cve_id__isempty=False) == 721

    kwargs = count_call.call_args.kwargs
    assert kwargs["client"] is session.flaws._client
    assert kwargs["limit"] == 1
    # Django-style filters normalize exactly like the list iterator's.
    assert kwargs["workflow_state"] == ["DONE"]
    assert kwargs["cve_id_isempty"] is False


def test_bearer_session_count_raises_on_non_200_status(mocker):
    """A count query answered with a non-200 status raises instead of
    returning 0: a zero would read to the KPI engine as "every selected
    flaw was deleted", rebuilding and serving an empty selection while
    OSIDB was merely unavailable."""
    mocker.patch(
        _FLAWS_LIST_SYNC_DETAILED,
        return_value=_failed_page(503),
    )

    session = osidb_bearer.BearerOSIDBSession(
        "https://osidb.example.com/", "user-access-token"
    )
    with pytest.raises(osidb_bearer.OSIDBUnexpectedStatus):
        session.flaws.count()


def test_validate_osidb_token_returns_verified_identity(mocker):
    verify = mocker.patch(
        "aegis_ai.toolsets.tools.osidb.osidb_bearer.auth_api.auth_token_verify_create.sync",
        return_value=SimpleNamespace(),
    )
    payload = (
        base64.urlsafe_b64encode(
            json.dumps({"preferred_username": "user@example.com"}).encode()
        )
        .decode()
        .rstrip("=")
    )
    token = f"header.{payload}.signature"

    assert (
        osidb_bearer.validate_osidb_token("https://osidb.example.com/", token)
        == "user@example.com"
    )
    assert verify.call_args.kwargs["body"].token == token


def test_validate_osidb_token_accepts_verified_opaque_token(mocker):
    response = MagicMock(status_code=200, content=b"{}", headers={})
    response.json.return_value = {}
    post = mocker.patch.object(
        osidb_bearer.auth_api.auth_token_verify_create.requests,
        "post",
        return_value=response,
    )
    token = "opaque-access-token"

    assert (
        osidb_bearer.validate_osidb_token("https://osidb.example.com/", token)
        == "verified-osidb-user"
    )
    post.assert_called_once_with(
        verify=True,
        auth=None,
        timeout=300.0,
        url="https://osidb.example.com/auth/token/verify",
        json={"token": token},
        headers={"Content-Type": "application/json"},
    )
