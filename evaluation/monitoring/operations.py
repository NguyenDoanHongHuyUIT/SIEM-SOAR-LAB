"""Small, read-only service probes. Never return AWS resource IDs, configuration or raw errors."""
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from botocore.exceptions import BotoCoreError, ClientError


def _guard(client, prefix):
    ids = client.list_detectors()["DetectorIds"]
    if not ids:
        return "warn", "Không có bộ phát hiện"
    enabled = client.get_detector(DetectorId=ids[0])["Status"] == "ENABLED"
    return ("ok", "Đã bật") if enabled else ("warn", "Đã tắt")


def _hosts(client, prefix):
    pages = client.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:siemsoar:plane", "Values": ["ondemand"]},
        {"Name": "tag:Name", "Values": [f"{prefix}-lab-*", f"{prefix}-wazuh-manager"]},
    ])
    states = [i["State"]["Name"] for page in pages for r in page["Reservations"] for i in r["Instances"]
              if i["State"]["Name"] != "terminated"]
    if not states:
        return "na", "Không thấy máy lab"
    if all(s == "stopped" for s in states):
        return "idle", f"{len(states)} máy đang tắt"
    running = states.count("running")
    return "na", f"{running}/{len(states)} máy đang chạy"


def _events(client, prefix):
    active = [client.describe_rule(Name=f"{prefix}-{k}")["State"] == "ENABLED" for k in ("guardduty", "wazuh")]
    return ("ok", "2 tuyến đã bật") if all(active) else ("warn", f"{sum(active)}/2 tuyến đã bật")


def _ingest(client, prefix):
    data = client.get_function_configuration(FunctionName=f"{prefix}-ingest")
    if data.get("State") == "Active" and data.get("LastUpdateStatus") == "Successful":
        return "ok", "Hàm sẵn sàng"
    return "warn", "Kiểm tra trạng thái hàm"


def _workflow(client, prefix):
    pages = client.get_paginator("list_state_machines").paginate()
    arn = next((s["stateMachineArn"] for p in pages for s in p["stateMachines"]
                if s["name"] == f"{prefix}-case-workflow"), None)
    if not arn:
        return "warn", "Chưa thấy quy trình"
    pages = client.get_paginator("list_executions").paginate(stateMachineArn=arn, statusFilter="RUNNING")
    return "na", f'{sum(len(p["executions"]) for p in pages)} lượt đang chạy'


def _alarms(client, prefix):
    pages = client.get_paginator("describe_alarms").paginate(AlarmNamePrefix=f"{prefix}-")
    alarms = [alarm for p in pages for alarm in p["MetricAlarms"]]
    if not alarms:
        return "na", "Chưa thấy cảnh báo"
    firing = sum(a["StateValue"] == "ALARM" for a in alarms)
    missing = sum(a["StateValue"] == "INSUFFICIENT_DATA" for a in alarms)
    suffix = f" · {missing} thiếu dữ liệu" if missing else ""
    return ("warn" if firing else "na" if missing else "ok"), f"{firing}/{len(alarms)} báo lỗi{suffix}"


PROBES = {"guardduty": _guard, "ec2": _hosts, "events": _events, "lambda": _ingest,
          "stepfunctions": _workflow, "cloudwatch": _alarms}


def collect(clients, prefix):
    def probe(name):
        try:
            return PROBES[name](clients[name], prefix)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in {"AccessDeniedException", "AccessDenied", "UnauthorizedOperation"}:
                return "na", "Thiếu quyền đọc"
            return "na", "Không đọc được"
        except (BotoCoreError, KeyError):
            return "na", "Chưa có dữ liệu"

    with ThreadPoolExecutor(max_workers=len(PROBES)) as pool:
        readings = dict(zip(PROBES, pool.map(probe, PROBES), strict=True))
    return {"checked": datetime.now(UTC).isoformat(), "services": readings}
