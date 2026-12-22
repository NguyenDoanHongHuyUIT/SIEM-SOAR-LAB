"""Shadow analysis of FIM observations. Never dispatch actions or infer intent."""
from collections import Counter
from datetime import datetime, timedelta
from pathlib import PurePosixPath


def _time(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("timezone required")
    return stamp


def profile(history, events, cutoff, revision):
    """Only earlier alerts form the empirical distribution. Never learn from the test batch."""
    start = _time(cutoff)
    counts, totals = Counter(), Counter()
    for row in history:
        if _time(row["time"]) >= start or row["revision"] != revision:
            raise ValueError("invalid baseline boundary or revision")
        totals[row["path"]] += 1
        if row["writer"]:
            counts[row["path"], row["writer"]] += 1
    output = []
    for row in events:
        if _time(row["time"]) < start or row["revision"] != revision:
            raise ValueError("invalid observation boundary or revision")
        path, writer = row["path"], row["writer"]
        known = sum(n for (p, _), n in counts.items() if p == path)
        same = counts[path, writer] if writer else None
        output.append({**row, "prior_rows": totals[path], "prior_known_writer": known,
                       "prior_same_writer": same, "historical_share": same / known if known and writer else None,
                       "intent": "unassessed"})
    return output


def _metrics(counts):
    def ratio(a, b):
        return counts[a] / (counts[a] + counts[b]) if counts[a] + counts[b] else None

    return {**{key: counts[key] for key in ("tp", "fp", "fn", "tn")},
            "recall": ratio("tp", "fn"), "false_positive_rate": ratio("fp", "tn")}


def compare(plan, windows, observations):
    """A positive means a metadata difference, not an attack. Labels enter only here."""
    paths = plan["paths"]
    if not windows or not paths or len(set(paths)) != len(paths):
        raise ValueError("missing or ambiguous reference")
    rows, used, previous = [], set(), None
    counts, attribution = Counter(), Counter()
    for window in windows:
        start, end = _time(window["start"]), _time(window["end"])
        if end - start < timedelta(seconds=plan["window_seconds"]) or (
                previous and start - previous < timedelta(seconds=plan["gap_seconds"])):
            raise ValueError("short or overlapping windows")
        previous = end
        for path in paths:
            before, after = window["before"].get(path), window["after"].get(path)
            if any(not isinstance(x, list) or len(x) != 5 or not all(type(n) is int for n in x)
                   for x in (before, after)):
                raise ValueError("incomplete stat")
            hits = []
            for i, event in enumerate(observations):
                if event["revision"] != plan["revision"] or event["path"] not in paths:
                    raise ValueError("unrelated observation")
                if event["path"] == path and start <= _time(event["time"]) < end:
                    used.add(i)
                    hits.append(event)
            changed = before != after
            label = ("tp" if changed else "fp") if hits else ("fn" if changed else "tn")
            counts[label] += 1
            writer = None
            if changed:
                # This checks agreement with the command, not identity or authorization of its caller.
                writer = "unassessed"
                if hits and all(h["writer"] for h in hits):
                    names = {PurePosixPath(h["writer"]).name for h in hits}
                    writer = "agree" if names == {window["command"]} else "disagree"
                attribution[writer] += 1
            rows.append({"start": window["start"], "path": path, "alerts": len(hits),
                         "outcome": label, "writer": writer})
    return {"unit": "path_window", "rows": rows, "file_change": _metrics(counts),
            "writer_agreement": dict(attribution), "outside_windows": len(observations) - len(used)}
