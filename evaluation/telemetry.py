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
        collect(source, "AWS/Events", "RuleName", f"{prefix}-{source}", ("Invocations", "FailedInvocations"))
    collect("ingest", "AWS/Lambda", "FunctionName", f"{prefix}-ingest", ("Invocations", "Errors", "Throttles"))
    collect("dlq", "AWS/SQS", "QueueName", f"{prefix}-ingest-dlq", ("ApproximateNumberOfMessagesVisible",), "Maximum")
    try:
        alarms = client.describe_alarms(AlarmNames=[f"{prefix}-workflow-failed"])["MetricAlarms"]
        arn, = [d["Value"] for alarm in alarms for d in alarm["Dimensions"] if d["Name"] == "StateMachineArn"]
        collect("workflow", "AWS/States", "StateMachineArn", arn, ("ExecutionsStarted", "ExecutionsFailed",
                                                                 "ExecutionsSucceeded", "ExecutionsTimedOut"))
    except (BotoCoreError, ClientError, KeyError, ValueError):
        series["workflow"] = {"status": "unavailable", "value": None}
    return {"start": start.isoformat(), "end": end.isoformat(), "period_seconds": 60, "series": series}
