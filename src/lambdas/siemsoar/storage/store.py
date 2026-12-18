"""DynamoDB single-table store: cases, audit trail, dedup locks, approval tokens, circuit breaker.

Item layout (pk, sk):
  CASE#<id>   META                  case record (indexed by dedup/resource/status GSIs)
  CASE#<id>   AUDIT#<ts>#<n>        append-only audit entries
  CASE#<id>   TOKEN#<gate>          single-use Step Functions task token (never sent to Slack)
  DEDUP#<key> LOCK                  atomic dedup window lock -> case_id
  ALERT#<id>  SEEN                  idempotency marker for at-least-once EventBridge delivery
  BREAKER#<n> BUCKET#<window>       idempotent isolation counter (string set of case ids)
  RUN#<id>    META                  simulation run + ground truth
"""

from __future__ import annotations

import secrets
from typing import Any

from botocore.exceptions import ClientError

from siemsoar import aws
from siemsoar.states import TERMINAL, Status, sources_for
from siemsoar.util import epoch, from_ddb, iso, to_ddb


class CaseNotFound(KeyError):
    pass


class InvalidTransition(Exception):
    def __init__(self, case_id: str, target: str, current: str | None):
        super().__init__(f"case {case_id}: cannot move to {target} from {current}")
        self.case_id, self.target, self.current = case_id, target, current


class TokenError(Exception):
    pass


class TokenMissing(TokenError):
    pass


class TokenUsed(TokenError):
    pass


def _cond_failed(err: ClientError) -> bool:
    return err.response["Error"]["Code"] == "ConditionalCheckFailedException"


class CaseStore:
    def __init__(self, table_name: str | None = None):
        from siemsoar.config import settings

        self.name = table_name or settings().table
        self.table = aws.resource("dynamodb").Table(self.name)

    # ---- cases -----------------------------------------------------------------
    def create_case(self, case: dict) -> dict:
        ts = iso()
        item = to_ddb({**case, "pk": f"CASE#{case['case_id']}", "sk": "META", "created_at": ts,
                       "updated_at": ts, "alert_count": case.get("alert_count", 1)})
        self.table.put_item(Item=item, ConditionExpression="attribute_not_exists(pk)")
        self.audit(case["case_id"], "case_created", "system", {"source": case.get("source"),
                                                              "rule_id": case.get("rule_id")})
        return from_ddb(item)

    def get_case(self, case_id: str) -> dict:
        res = self.table.get_item(Key={"pk": f"CASE#{case_id}", "sk": "META"}, ConsistentRead=True)
        if "Item" not in res:
            raise CaseNotFound(case_id)
        return from_ddb(res["Item"])

    def update_case(self, case_id: str, **attrs: Any) -> None:
        """Set arbitrary attributes on the META item (not status; use transition())."""
        attrs = to_ddb({**attrs, "updated_at": iso()})
        names = {f"#a{i}": k for i, k in enumerate(attrs)}
        values = {f":v{i}": v for i, v in enumerate(attrs.values())}
        expr = "SET " + ", ".join(f"#a{i} = :v{i}" for i in range(len(attrs)))
        self.table.update_item(Key={"pk": f"CASE#{case_id}", "sk": "META"}, UpdateExpression=expr,
                               ExpressionAttributeNames=names, ExpressionAttributeValues=values,
                               ConditionExpression="attribute_exists(pk)")

    def transition(self, case_id: str, target: Status, actor: str = "system",
                   detail: dict | None = None, *, expected_alert_count: int | None = None, **attrs: Any) -> dict:
        """Conditional status change; guards against double clicks and out-of-order steps."""
        target = Status(target)
        sources = [s.value for s in sources_for(target)]
        ts = iso()
        attrs = {**attrs, "updated_at": ts, f"{target.value.lower()}_at": ts}
        names = {"#s": "status"}
        values = {":t": target.value}
        sets = ["#s = :t"]
        for i, (k, v) in enumerate(attrs.items()):
            names[f"#a{i}"] = k
            values[f":a{i}"] = to_ddb(v)
            sets.append(f"#a{i} = :a{i}")
        for i, src in enumerate(sources):
            values[f":s{i}"] = src
        cond = "attribute_exists(pk) AND #s IN (" + ",".join(f":s{i}" for i in range(len(sources))) + ")"
        if expected_alert_count is not None:
            cond += " AND alert_count = :expected_count"
            values[":expected_count"] = expected_alert_count
        try:
            old = self.table.update_item(
                Key={"pk": f"CASE#{case_id}", "sk": "META"}, UpdateExpression="SET " + ", ".join(sets),
                ConditionExpression=cond, ExpressionAttributeNames=names,
                ExpressionAttributeValues=values, ReturnValues="UPDATED_OLD")
        except ClientError as err:
            if not _cond_failed(err):
                raise
            try:
                current = self.get_case(case_id)["status"]
            except CaseNotFound:
                current = None
            raise InvalidTransition(case_id, target.value, current) from err
        previous = old.get("Attributes", {}).get("status")
        self.audit(case_id, f"status:{target.value}", actor, {"from": previous, **(detail or {})})
        return {"from": previous, "to": target.value, "at": ts}

    def _paginate(self, method: str, **kwargs) -> list[dict]:
        items: list[dict] = []
        fn = getattr(self.table, method)
        while True:
            res = fn(**kwargs)
            items += res.get("Items", [])
            if "LastEvaluatedKey" not in res:
                return items
            kwargs["ExclusiveStartKey"] = res["LastEvaluatedKey"]

    def list_cases(self, status: str | None = None, limit: int = 1000) -> list[dict]:
        if status:
            items = self._paginate("query", IndexName="status-index", ScanIndexForward=False,
                                   KeyConditionExpression="#s = :s", ExpressionAttributeNames={"#s": "status"},
                                   ExpressionAttributeValues={":s": status})
        else:
            items = self._paginate("scan", FilterExpression="sk = :m AND begins_with(pk, :c)",
                                   ExpressionAttributeValues={":m": "META", ":c": "CASE#"})
        return from_ddb(items)[:limit]

    def cases_for_resource(self, resource_id: str, since: str | None = None) -> list[dict]:
        key = "resource_id = :r" + (" AND created_at > :t" if since else "")
        vals = {":r": resource_id, **({":t": since} if since else {})}
        query = {"IndexName": "resource-index", "KeyConditionExpression": key, "ExpressionAttributeValues": vals}
        rows = []
        while True:
            page = self.table.query(**query)
            rows.extend(page.get("Items", []))
            if not page.get("LastEvaluatedKey"):
                return from_ddb(rows)
            query["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    # ---- audit -----------------------------------------------------------------
    def audit(self, case_id: str, action: str, actor: str, detail: dict | None = None) -> None:
        ts = iso()
        self.table.put_item(
            Item=to_ddb({"pk": f"CASE#{case_id}", "sk": f"AUDIT#{ts}#{secrets.token_hex(2)}", "ts": ts,
                         "action": action, "actor": actor, "detail": detail or {}}),
            ConditionExpression="attribute_not_exists(sk)")

    def list_audit(self, case_id: str) -> list[dict]:
        query = {"KeyConditionExpression": "pk = :p AND begins_with(sk, :a)",
                 "ExpressionAttributeValues": {":p": f"CASE#{case_id}", ":a": "AUDIT#"}, "ConsistentRead": True}
        rows = []
        while True:
            page = self.table.query(**query)
            rows.extend(page.get("Items", []))
            if not page.get("LastEvaluatedKey"):
                return from_ddb(rows)
            query["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    # ---- dedup & idempotency ------------------------------------------------------
    def first_delivery(self, source_id: str, ttl: int = 86400) -> bool:
        """True the first time an alert id is seen (EventBridge is at-least-once)."""
        try:
            self.table.put_item(Item={"pk": f"ALERT#{source_id}", "sk": "SEEN", "ttl": epoch() + ttl},
                                ConditionExpression="attribute_not_exists(pk)")
            return True
        except ClientError as err:
            if _cond_failed(err):
                return False
            raise

    def acquire_dedup(self, dedup_key: str, case_id: str, window: int) -> str | None:
        """Atomically claim the dedup window. Returns None if acquired, else the existing case id."""
        now = epoch()
        try:
            self.table.put_item(
                Item={"pk": f"DEDUP#{dedup_key}", "sk": "LOCK", "case_id": case_id,
                      "expires_at": now + window, "ttl": now + window + 86400},
                ConditionExpression="attribute_not_exists(pk) OR expires_at < :now",
                ExpressionAttributeValues={":now": now})
            return None
        except ClientError as err:
            if not _cond_failed(err):
                raise
            res = self.table.get_item(Key={"pk": f"DEDUP#{dedup_key}", "sk": "LOCK"}, ConsistentRead=True)
            return res.get("Item", {}).get("case_id")

    def release_dedup(self, dedup_key: str, case_id: str) -> None:
        try:
            self.table.delete_item(Key={"pk": f"DEDUP#{dedup_key}", "sk": "LOCK"},
                                   ConditionExpression="case_id = :c", ExpressionAttributeValues={":c": case_id})
        except ClientError as err:
            if not _cond_failed(err):
                raise

    def delivery_seen(self, delivery: str) -> bool:
        return "Item" in self.table.get_item(Key={"pk": f"ALERT#{delivery}", "sk": "SEEN"}, ConsistentRead=True)

    def active_lock(self, key: str) -> dict | None:
        item = self.table.get_item(Key={"pk": f"DEDUP#{key}", "sk": "LOCK"}, ConsistentRead=True).get("Item")
        return item if item and item["expires_at"] >= epoch() else None

    def merge_target(self, cid: str) -> dict | None:
        """Read only the fields needed to condition a merge, even on a large enriched case."""
        result = self.table.get_item(
            Key={"pk": f"CASE#{cid}", "sk": "META"}, ConsistentRead=True,
            ProjectionExpression="case_id, #status, #sample, alert_count",
            ExpressionAttributeNames={"#status": "status", "#sample": "sample"})
        return from_ddb(result["Item"]) if "Item" in result else None

    def get_dispatch(self, cid):
        key = {"pk": f"DISPATCH#{cid}", "sk": "DISPATCH"}
        return self.table.get_item(Key=key, ConsistentRead=True)["Item"]

    def confirm_dispatch(self, cid, arn):
        self.table.update_item(
            Key={"pk": f"CASE#{cid}", "sk": "META"},
            UpdateExpression="SET execution_arn = :arn, dispatch_confirmed_at = if_not_exists(dispatch_confirmed_at, :ts)",
            ConditionExpression="attribute_exists(pk) AND (attribute_not_exists(execution_arn) OR execution_arn = :arn)",
            ExpressionAttributeValues={":arn": arn, ":ts": iso()})

    def record_delivery(self, delivery: str, case: dict, window: int, request: dict | None, lock=None, current=None) -> bool:
        """Commit receipt, dedup owner, case and provenance together. False requires a fresh read."""
        now, ts = epoch(), iso()
        cid = current["case_id"] if current else case["case_id"]
        pk = f"CASE#{cid}"

        def put(item, condition="attribute_not_exists(pk)", **options):
            return {"Put": {"TableName": self.name, "Item": to_ddb(item),
                            "ConditionExpression": condition, **options}}

        receipt = put({"pk": f"ALERT#{delivery}", "sk": "SEEN", "ttl": now + 86400, "case_id": cid})
        if current is None:
            owner = put({"pk": f"DEDUP#{case['dedup_key']}", "sk": "LOCK", "case_id": cid,
                         "expires_at": now + window, "ttl": now + window + 86400},
                        "attribute_not_exists(pk) OR expires_at < :now", ExpressionAttributeValues={":now": now})
            meta = put({**case, "pk": pk, "sk": "META", "created_at": ts, "updated_at": ts, "alert_count": 1})
            action = "case_created"
            detail = {"source": case["source"], "rule_id": case["rule_id"]}
        else:
            if not lock or lock["case_id"] != cid or Status(current["status"]) in TERMINAL:
                raise ValueError("invalid merge target")
            # Retain the original expiration. Do not extend the window with each delivery.
            owner = put(lock, "case_id = :cid AND expires_at = :expiry AND expires_at >= :now",
                        ExpressionAttributeValues={":cid": cid, ":expiry": lock["expires_at"], ":now": now})
            count = current["alert_count"] + 1
            meta = {"Update": {
                "TableName": self.name, "Key": {"pk": pk, "sk": "META"},
                "ConditionExpression": "alert_count = :before AND #s = :status",
                "UpdateExpression": ("SET alert_count = :count, last_seen = :event, updated_at = :ts, "
                                     "merged_at = list_append(if_not_exists(merged_at, :empty), :append)"),
                "ExpressionAttributeNames": {"#s": "status"},
                "ExpressionAttributeValues": {":before": count - 1, ":count": count, ":event": case["event_time"],
                                              ":status": current["status"], ":ts": ts, ":empty": [], ":append": [ts]}}}
            action = "alert_deduplicated"
            detail = {"source_id": case["source_id"], "alert_count": count,
                      "event_time": case["event_time"], "origin": case["origin"]}
        audit = put({"pk": pk, "sk": f"AUDIT#{ts}#{secrets.token_hex(8)}", "ts": ts, "action": action,
                     "actor": "system", "detail": detail})
        writes = [receipt, owner, meta, audit]
        if current is None:
            if not request or request["pk"] != f"DISPATCH#{cid}" or request["sk"] != "DISPATCH":
                raise ValueError("dispatch does not belong to opening case")
            writes.insert(1, put(request))
        try:
            self.table.meta.client.transact_write_items(TransactItems=writes,
                                                        ClientRequestToken=secrets.token_hex(16))
            return True
        except ClientError as err:
            reasons = {r.get("Code") for r in err.response.get("CancellationReasons", [])} - {"None", None}
            if (err.response["Error"]["Code"] == "TransactionCanceledException" and reasons
                    and reasons <= {"ConditionalCheckFailed", "TransactionConflict"}):
                return False
            raise

    # ---- approval tokens ----------------------------------------------------------
    def save_token(self, case_id: str, gate: str, token: str, ttl: int) -> None:
        self.table.put_item(Item={"pk": f"CASE#{case_id}", "sk": f"TOKEN#{gate}", "task_token": token,
                                  "used": False, "created_at": iso(), "ttl": epoch() + ttl + 86400})

    def consume_token(self, case_id: str, gate: str) -> str:
        """Single-use: flips used False->True atomically. A double click gets TokenUsed."""
        key = {"pk": f"CASE#{case_id}", "sk": f"TOKEN#{gate}"}
        try:
            res = self.table.update_item(
                Key=key, UpdateExpression="SET used = :t, used_at = :u",
                ConditionExpression="attribute_exists(pk) AND used = :f",
                ExpressionAttributeValues={":t": True, ":f": False, ":u": iso()}, ReturnValues="ALL_NEW")
        except ClientError as err:
            if not _cond_failed(err):
                raise
            exists = bool(self.table.get_item(Key=key, ConsistentRead=True).get("Item"))
            raise (TokenUsed if exists else TokenMissing)(f"{case_id}/{gate}") from err
        return res["Attributes"]["task_token"]

    def release_token(self, case_id: str, gate: str) -> None:
        """Undo consume_token when delivering the decision to Step Functions failed transiently."""
        self.table.update_item(Key={"pk": f"CASE#{case_id}", "sk": f"TOKEN#{gate}"},
                               UpdateExpression="SET used = :f", ExpressionAttributeValues={":f": False})

    def has_open_token(self, case_id: str, gate: str) -> bool:
        item = self.table.get_item(Key={"pk": f"CASE#{case_id}", "sk": f"TOKEN#{gate}"}).get("Item")
        return bool(item) and not item.get("used")

    # ---- circuit breaker ----------------------------------------------------------
    def breaker_register(self, case_id: str, limit: int, window: int, now: int | None = None) -> tuple[int, bool]:
        """Register an isolation attempt. Idempotent per case; returns (count, tripped).

        Attempts are kept in fixed buckets of `window` seconds, and the count is taken over the current AND the previous
        bucket. With the current bucket alone, a burst straddling a bucket boundary (two isolations at 09:59:59, two at
        10:00:01) would never trip. Any `window`-long interval lies inside two consecutive buckets, so more than `limit`
        isolations within `window` seconds always trip; the price is that attempts up to 2 x window apart may also
        count together, which errs on the side of stopping automation.
        """
        bucket = (epoch() if now is None else now) // window
        res = self.table.update_item(
            Key={"pk": "BREAKER#isolation", "sk": f"BUCKET#{bucket}"},
            UpdateExpression="ADD cases :c SET #t = :ttl",
            ExpressionAttributeNames={"#t": "ttl"},
            ExpressionAttributeValues={":c": {case_id}, ":ttl": (bucket + 3) * window},
            ReturnValues="ALL_NEW")
        previous = self.table.get_item(Key={"pk": "BREAKER#isolation", "sk": f"BUCKET#{bucket - 1}"},
                                       ConsistentRead=True).get("Item", {})
        count = len(set(res["Attributes"]["cases"]) | set(previous.get("cases", set())))
        return count, count > limit

    # ---- simulation runs ------------------------------------------------------------
    def record_expectation(self, run: dict) -> None:
        """Write once before the trial. A later result must never replace this separate row."""
        self.table.put_item(Item=to_ddb({
            "pk": f"RUN#{run['run_id']}", "sk": "EXPECTATION", "recorded_at": iso(),
            "run_id": run["run_id"], "scenario": run["scenario"], "expect": run["expect"],
            "malicious": run["malicious"], "kind": run["kind"], "evaluation_scope": run.get("evaluation_scope", "detection"),
            "canary": run.get("canary", False), "techniques": run.get("techniques", []),
        }), ConditionExpression="attribute_not_exists(pk)")

    def put_run(self, run: dict) -> None:
        self.table.put_item(Item=to_ddb({**run, "pk": f"RUN#{run['run_id']}", "sk": "META"}))

    def list_runs(self) -> list[dict]:
        return from_ddb(self._paginate("scan", FilterExpression="begins_with(pk, :p) AND sk = :m",
                                       ExpressionAttributeValues={":p": "RUN#", ":m": "META"}))
