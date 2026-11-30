"""The GitHub connector reviews the outside collaborators too.

An outside collaborator reaches repositories without being a member of the
organization: a review that only lists the members misses them.
"""
import asyncio
import importlib.util
import os

HERE = os.path.dirname(__file__)
PATH = os.path.join(HERE, "..", "..", "addons", "generic", "github_org", "github_org.py")


def _load():
    spec = importlib.util.spec_from_file_location("github_org_under_test", PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Resp:
    def __init__(self, data):
        self._data = data

    def json(self):
        return self._data


def _sync(monkeypatch, members, outside, teams=(), team_members=None, filters=(), results=None):
    mod = _load()
    lists = {"/members": list(members), "/teams": list(teams),
             "/outside_collaborators": outside if isinstance(outside, Exception) else list(outside)}

    async def paginate(client, url, token, params=None):
        for slug, people in (team_members or {}).items():
            if url.endswith(f"/teams/{slug}/members"):
                return people
        value = next(v for k, v in lists.items() if url.endswith(k))
        if isinstance(value, Exception):
            raise value
        return value

    async def request(client, url, token, params=None):
        if "/memberships/" in url:
            return _Resp({"role": "admin" if url.endswith("/alice") else "member"})
        return _Resp({})

    monkeypatch.setattr(mod, "_github_paginate", paginate)
    monkeypatch.setattr(mod, "_github_request", request)
    plugin = mod.GitHubOrgPlugin()
    result = asyncio.run(plugin.sync({"organization": "medsecure", "access_token": "x"}, list(filters)))
    if results is not None:
        results.append(result)
    return mod, {u.raw_data["login"]: u for u in result.users}


def test_outside_collaborators_are_listed_with_their_role(monkeypatch):
    mod, users = _sync(monkeypatch, [{"login": "alice", "type": "User"}], [{"login": "bob-ext", "type": "User"}])
    assert set(users) == {"alice", "bob-ext"}
    assert users["alice"].roles == ["admin"] and users["alice"].raw_data["outside_collaborator"] is False
    bob = users["bob-ext"]
    assert bob.roles == [mod.OUTSIDE_COLLABORATOR] and bob.raw_data["outside_collaborator"] is True
    assert bob.groups == [] and bob.type_compte == "personnel"
    assert bob.email == "bob-ext@users.noreply.github.com"


def test_a_member_listed_as_outside_too_keeps_the_membership(monkeypatch):
    _, users = _sync(monkeypatch, [{"login": "alice", "type": "User"}], [{"login": "alice", "type": "User"}])
    assert users["alice"].roles == ["admin"] and users["alice"].raw_data["outside_collaborator"] is False


def test_a_team_filter_keeps_only_that_team_so_no_outside_collaborator(monkeypatch):
    _, users = _sync(monkeypatch, [{"login": "alice", "type": "User"}], [{"login": "bob-ext", "type": "User"}],
                     teams=[{"slug": "core", "name": "Core"}], team_members={"core": [{"login": "alice"}]},
                     filters=["core"])
    assert set(users) == {"alice"}


def test_a_token_that_cannot_list_them_still_reviews_the_members(monkeypatch):
    results = []
    _, users = _sync(monkeypatch, [{"login": "alice", "type": "User"}], RuntimeError("403 Forbidden"), results=results)
    assert set(users) == {"alice"}
    assert len(results[0].errors) == 1 and "outside collaborators" in results[0].errors[0]
