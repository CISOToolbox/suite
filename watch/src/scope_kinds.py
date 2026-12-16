"""Kinds of watch given to scopes saved before they existed.

Migration 016 applies these rules to the database; a backup taken before it
goes through :func:`settle_legacy_scopes` when restored, so the same scope
gets the same kind either way:

- a threat prompt and technologies: the scope did both watches. It stays a
  "vuln" watch with its technologies, and a new "threat" watch, named
  "<name> — threats", takes the prompt, the threat cadence and a copy of the
  recipients;
- a threat prompt and no technology: a "threat" watch;
- anything else: a "vuln" watch.

Likewise, :func:`settle_legacy_targets` gives a technology saved before
migration 017 the origin the migration gives it.
"""
from __future__ import annotations

import copy
import uuid


def settle_legacy_scopes(scopes: list[dict], targets: list[dict],
                         recipients: list[dict]) -> tuple[list[dict], list[dict]]:
    """The scope and recipient rows of a backup, every scope with a kind.
    Rows that already have one are left as they are."""
    with_targets = {str(t.get("scope_id")) for t in targets}
    out_scopes: list[dict] = []
    out_recipients = list(recipients)
    for row in scopes:
        if row.get("kind"):
            out_scopes.append(row)
            continue
        row = dict(row)
        has_prompt = bool((row.get("threat_prompt") or "").strip())
        if not has_prompt:
            row["kind"] = "vuln"
        elif str(row.get("id")) not in with_targets:
            row["kind"] = "threat"
        else:
            threat = copy.deepcopy(row)
            threat.update(id=str(uuid.uuid4()), kind="threat", digest_enabled=False,
                          name=(row.get("name") or "")[:189] + " — threats")
            row.update(kind="vuln", threat_prompt="")
            out_scopes.append(threat)
            out_recipients += [{**r, "scope_id": threat["id"]} for r in recipients
                               if str(r.get("scope_id")) == str(row.get("id"))]
        out_scopes.append(row)
    return out_scopes, out_recipients


def settle_legacy_targets(scopes: list[dict], targets: list[dict]) -> list[dict]:
    """The technology rows of a backup, each with an origin: one saved
    before origins existed was derived from the context of a contextual
    watch, and added by hand anywhere else. Rows that have one are left as
    they are."""
    contextual = {str(s.get("id")) for s in scopes if s.get("kind") == "contextual"}
    return [row if row.get("origin") else
            {**row, "origin": "extracted" if str(row.get("scope_id")) in contextual else "manual"}
            for row in targets]
