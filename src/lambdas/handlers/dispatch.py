"""DynamoDB stream fallback. A failed batch is retried by the event source mapping."""
from siemsoar import aws
from siemsoar.dispatch import recover
from siemsoar.storage.store import CaseStore


def handler(event, context=None):
    store = CaseStore()
    results = []
    for record in event["Records"]:
        if record.get("eventSource") != "aws:dynamodb" or record.get("eventName") != "INSERT":
            continue
        keys = record["dynamodb"]["Keys"]
        if keys.get("sk") != {"S": "DISPATCH"}:
            continue
        pk = keys["pk"]["S"]
        if not pk.startswith("DISPATCH#"):
            raise ValueError("unexpected dispatch key")
        results.append(recover(store, aws.client("stepfunctions"), pk.removeprefix("DISPATCH#")))
    return results
