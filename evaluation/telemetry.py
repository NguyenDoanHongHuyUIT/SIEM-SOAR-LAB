"""Read existing AWS counters. Missing series are not measurements of zero."""
from datetime import UTC, datetime, timedelta

from botocore.exceptions import BotoCoreError, ClientError


def read_metrics(client, prefix, minutes=60, now=None):
    if not 1 <= minutes <= 1440:
        raise ValueError("minutes must be between 1 and 1440")
    end = (now or datetime.now(UTC)).replace(second=0, microsecond=0)
    start = end - timedelta(minutes=minutes)
    series = {}

    def collect(label, namespace, dimension, value, names, statistic="Sum"):
        for name in names:
            row = {"stat": statistic, "value": None, "last_point": None, "points": 0}
            series[f"{label}.{name}"] = row
            try:
                result = client.get_metric_statistics(
                    Namespace=namespace, MetricName=name, StartTime=start, EndTime=end,
                    Dimensions=[{"Name": dimension, "Value": value}], Statistics=[statistic], Period=60)
                points = result["Datapoints"]
                if not points:
                    row["status"] = "no_data"
                    continue
                values = [p[statistic] for p in points]
                latest = max(p["Timestamp"] for p in points)
                row.update(status="observed", points=len(points), last_point=latest.isoformat(),
                           value=sum(values) if statistic == "Sum" else max(values))
            except (BotoCoreError, ClientError, KeyError):
                row["status"] = "unavailable"

    for source in ("guardduty", "wazuh"):
        collect(source, "AWS/Events", "RuleName", f"{prefix}-{source}", ("Invocations", "FailedInvocations",
                                                                         "InvocationsFailedToBeSentToDlq"))
    collect("ingest", "AWS/Lambda", "FunctionName", f"{prefix}-ingest", ("Invocations", "Errors", "Throttles",
                                                                             "AsyncEventsDropped", "DeadLetterErrors"))
    collect("dlq", "AWS/SQS", "QueueName", f"{prefix}-ingest-dlq", ("ApproximateNumberOfMessagesVisible",), "Maximum")
    try:
        alarms = client.describe_alarms(AlarmNames=[f"{prefix}-workflow-failed"])["MetricAlarms"]
        arn, = [d["Value"] for alarm in alarms for d in alarm["Dimensions"] if d["Name"] == "StateMachineArn"]
        collect("workflow", "AWS/States", "StateMachineArn", arn, ("ExecutionsStarted", "ExecutionsFailed",
                                                                 "ExecutionsSucceeded", "ExecutionsTimedOut"))
    except (BotoCoreError, ClientError, KeyError, ValueError):
        series["workflow"] = {"status": "unavailable", "value": None}
    return {"start": start.isoformat(), "end": end.isoformat(), "period_seconds": 60, "series": series}


def delivery_health(events, functions, sqs, prefix):
    """Inspect configuration and approximate queue counts. Never receive messages or expose ARNs."""
    checks = {}
    errors = (BotoCoreError, ClientError, KeyError, ValueError, TypeError)
    queue = function = None
    counts = None
    try:
        url = sqs.get_queue_url(QueueName=f"{prefix}-ingest-dlq")["QueueUrl"]
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
            "QueueArn", "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
            "ApproximateNumberOfMessagesDelayed"])["Attributes"]
        queue = attrs["QueueArn"]
        counts = {name: int(attrs["ApproximateNumberOfMessages" + suffix]) for name, suffix in
                  (("visible", ""), ("in_flight", "NotVisible"), ("delayed", "Delayed"))}
        checks["queue"] = "backlog" if any(counts.values()) else "empty"
    except errors:
        checks["queue"] = "unavailable"

    def compare(actual, expected):
        if not expected:
            return "unavailable"
        return "match" if actual == expected else "mismatch" if actual else "missing"

    try:
        cfg = functions.get_function_configuration(FunctionName=f"{prefix}-ingest")
        function = cfg["FunctionArn"]
        checks["lambda.dlq"] = compare(cfg.get("DeadLetterConfig", {}).get("TargetArn"), queue)
    except errors:
        checks["lambda.dlq"] = "unavailable"
    for source in ("guardduty", "wazuh"):
        rule = f"{prefix}-{source}"
        try:
            checks[source] = events.describe_rule(Name=rule)["State"]
            page = events.list_targets_by_rule(Rule=rule)
            if page.get("NextToken") or len(page["Targets"]) != 1:
                checks[source + ".target"] = "unexpected_target_count"
                checks[source + ".dlq"] = "unavailable"
                continue
            target = page["Targets"][0]
            checks[source + ".target"] = compare(target["Arn"], function)
            checks[source + ".dlq"] = compare(target.get("DeadLetterConfig", {}).get("Arn"), queue)
        except errors:
            checks.setdefault(source, "unavailable")
            checks[source + ".target"] = checks[source + ".dlq"] = "unavailable"
    return {"checks": checks, "approximate_messages": counts,
            "attention": sorted(k for k, v in checks.items() if v not in {"match", "ENABLED", "empty"})}
