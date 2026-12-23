"""Render citations from the verified in-memory brief. Never display model-authored text."""
from datetime import datetime, timedelta


def prioritize(links):
    """Stable, inspectable comparator. No threshold or risk score."""
    return sorted(range(len(links)), key=lambda i: len(links[i]["basis"]) == 1)[:3]


def summarize(brief, selection=None):
    report = {"state": "unverified", "authorization": "unknown", "necessity": "unassessed", "observations": []}
    if brief.get("state") != "verified":
        return report
    links, events = brief["links"], brief["timeline"]
    if not links:
        return {**report, "state": "no_direct_links"}
    if selection is not None:
        if selection.get("state") != "selected":
            return {**report, "state": "no_model_selection"}
        index = {f"/analyst/links/{i}": i for i in range(len(links))}
        refs = selection.get("citations")
        if (not isinstance(refs, list) or not 1 <= len(refs) <= 3 or
                not all(isinstance(r, str) and r in index for r in refs) or len(set(refs)) != len(refs)):
            return {**report, "state": "invalid_citation"}
        chosen = [index[r] for r in refs]
    else:
        chosen = prioritize(links)
    items = []
    for i in chosen:
        link = links[i]
        a, b = (events[link[key]] for key in ("from", "to"))
        delta = datetime.fromisoformat(b["event_time"]) - datetime.fromisoformat(a["event_time"])
        items.append({"citation": f"/analyst/links/{i}", "basis": link["basis"],
                      "relative_microseconds": delta // timedelta(microseconds=1),
                      "events": [{k: row[k] for k in ("source", "event_time", "rule_id", "citation", "identity")}
                                 for row in (a, b)]})
    return {**report, "state": "cited", "observations": items}
