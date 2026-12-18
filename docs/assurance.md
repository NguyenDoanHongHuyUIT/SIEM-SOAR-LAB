# Đối chiếu cảnh báo và kiểm tra đề xuất SOAR

Chạy từ thư mục gốc của repo. `--live` đọc toàn bộ lịch sử trong bảng vụ việc và chỉ số CloudWatch của các phút đã trọn vẹn. Không khởi chạy workflow hay sửa dữ liệu AWS.

```powershell
$env:AWS_DEFAULT_REGION='us-east-1'
$env:NAME_PREFIX='siemsoar'
$env:CASES_TABLE='siemsoar-cases'
python -m evaluation.assurance --live --minutes 60 --out reports/assurance.json
python -m evaluation.assurance --cases cases.json --runs runs.json --events events.json --manifest manifest.json
python -m evaluation.assurance --events events.json
```

## Cách đọc

- `history.opening_origins` đếm theo sự cố. Chỉ cảnh báo mở sự cố được xét. `sample` dựa trên cờ của nhà cung cấp. `simulation` đòi hỏi liên kết lượt chạy và kỳ vọng phù hợp theo `evaluate.attribution`. Các trường hợp còn lại là `unknown`.
- `history.detectors` đếm từng cảnh báo có bản ghi, gồm cả cảnh báo gộp. `native` chỉ cho biết tên loại GuardDuty khớp danh mục có SHA-256 trong báo cáo. Điều này không xác thực người gửi hay hành vi gây ra cảnh báo.
- Với Wazuh và Suricata, cung cấp bản manifest của lần phát hành bằng `--manifest` (có thể lặp lại). Kiểm tra revision, engine, mã luật Wazuh, trạng thái, nhóm phản ứng và SID nếu có. `project` là luật của đồ án, `wraps` liệt kê luật cha do metadata khai báo. `et-open` là nguồn chữ ký, phần ánh xạ Wazuh vẫn thuộc đồ án. Manifest do người vận hành cung cấp, chưa xác thực chữ ký. Thiếu bằng chứng hoặc trùng phiên bản thì giữ `unknown`. Không suy luận từ tên, dải ID hay nội dung log.
- `audit_counts` đếm bản ghi theo hành động. `last_audit` là lần ghi gần nhất. `event_to_case_seconds` tính từ thời gian sự kiện đến lúc tạo sự cố, bao gồm thời gian tại nguồn. Các giá trị âm chỉ giữ ở chi tiết. Độ trễ này không đo riêng thời gian xử lý Lambda.
- `metrics` dùng tổng trong cửa sổ cho bộ đếm và cực đại cho số tin chờ tại DLQ. `no_data` là không có điểm đo, `unavailable` là không đọc được. Các giai đoạn có thể thử lại, gộp cảnh báo hoặc chạy qua ranh giới thời gian. Không trừ các bộ đếm để suy ra số sự kiện mất.

## Shadow Mode

`events.json` là mảng các đối tượng có trường `event` chứa nguyên bản EventBridge envelope và trường tùy chọn `facts` chứa các quan sát boolean tại thời điểm cần kiểm tra. Để đối chiếu vận chuyển, dùng bản xuất độc lập của các sự kiện dự kiến chuyển tiếp. Giữ nguyên ID, thời gian, phiên bản và nguồn. Dữ liệu thô có thể nhạy cảm, chỉ lưu cục bộ. `cases.json` và `runs.json` là hai mảng tương ứng với kết quả của `read_history`, gồm audit và kỳ vọng đã đăng ký.

- EC2 dùng `instance_exists`, `protected`, `workload`. IAM dùng `allowed_prefix`, `user_exists`, `key_active`, `protected`. Chỉ ghi dữ kiện đã quan sát cho đúng tài nguyên. Chế độ ngoại tuyến không tra cứu AWS, không tự ánh xạ tên agent sang EC2 và không xác thực độc lập các dữ kiện cung cấp.
- `requested` là đề xuất đầu vào. `decision` ghi bước kiểm tra phạm vi theo chính sách hiện hành. `complete=false` biểu thị thiếu dữ kiện hoặc yêu cầu không hợp lệ. Chế độ này không gửi thông báo, phê duyệt, thực thi hoặc chấm độ chính xác. Lịch sử thiếu `decision_trace` vẫn để trống.
- `observed_id` chỉ xác nhận trùng SHA-256 của nguồn và mã giao nhận. `ambiguous` là trùng lặp. `not_observed` là chưa thấy mã trong dữ liệu đối chiếu, có thể do thiếu lịch sử hoặc sự kiện chưa đến. `shadow=null` khi không có đầu vào độc lập. Không coi các trạng thái này là bằng chứng tấn công hoặc mất log.

## Mở rộng

Với biến thể mới của cùng engine, thêm metadata có tài liệu nguồn, mẫu kiểm thử dương và âm, rồi kiểm tra bằng công cụ hiện hữu ở trạng thái shadow. Khai báo kỳ vọng trước khi chạy. Không dùng mẫu nhà cung cấp để đo khả năng phát hiện. Chỉ thêm hành động mới khi đã có cách xác minh mục tiêu, thu thập dữ kiện, kiểm tra phạm vi, phê duyệt, kiểm tra lại trước thực thi và khôi phục. Các phần dùng chung nằm ở `siemsoar/detection/schema.py`, `handlers/enrich.py` và `siemsoar/analysis/scope.py`. Mỗi engine mới cần bộ chuẩn hóa và cách xác thực nguồn riêng trước khi phân loại.


## Kiểm tra một quyết định

```powershell
python -m tools.soarctl explain $caseId --verify-bucket $env:EVIDENCE_BUCKET
```

Chọn đúng bucket của lab. Lệnh đọc bản ghi, lịch sử và bằng chứng S3. Kết quả có thể chứa thông tin tài nguyên nên chỉ dùng trong phạm vi vận hành.

| Trường | Căn cứ và giới hạn |
|---|---|
| `origin.severity_native` | Mức độ từ trường ghi tại `origin.selection.severity_path`. Wazuh thiếu mức độ được giữ là chưa biết. Mức 0 thực sự do nguồn gửi vẫn là 0. |
| `origin.selection.vendor_band` | Khoảng mức độ GuardDuty và đường dẫn tham chiếu của nhà cung cấp. Mức độ không phải xác suất bị xâm nhập. |
| `origin.selection.catalogue` | Nhãn tài nguyên của loại cảnh báo, lấy nguyên văn từ danh mục GuardDuty đã lưu trong repo. SHA-256 tính trên ánh xạ tên sang nhãn. Nhãn thiếu, không khớp hoặc bao gồm nhiều loại tài nguyên sẽ dừng ở xem xét. |
| `origin.selection.operator_policy` | Quyết định của lab về mức độ đủ điều kiện hoặc nhóm yêu cầu phản ứng. Xem thêm `resource_policy`, `policy_sha256` và lịch sử Git của `policy.toml`. |
| `decision_trace.checks[]` | Mỗi phép kiểm tra lưu điều kiện, kết quả và quan sát. `observed_at` là thời điểm bộ thu thập ghi nhận. Với nguồn `opening_alert`, xem thêm `event_time`. Chỉ lưu trường cần thiết, không sao chép toàn bộ phản hồi API. |
| `decision_trace.necessity` | `unassessed` nghĩa là tính cần thiết của hành động chưa được đánh giá. Cần người vận hành kiểm chứng ngữ cảnh trước khi duyệt. |
| `history[].breaker_check` | Số lượt thực tế từ bộ đếm, cửa sổ thời gian, giới hạn và nguồn cấu hình. Giới hạn này là rào chắn vận hành. |

Thiếu thẻ bảo vệ tùy chọn được ghi là `present=false`. Theo chính sách lab hiện có, thẻ vắng mặt cho phép tiếp tục kiểm tra. Giá trị thẻ không hợp lệ, thiếu thẻ vùng bắt buộc hoặc thiếu bản ghi cảnh báo gốc đầy đủ đều không cho phép đề xuất cô lập. Các trường IAM chứa định danh có thể được tham chiếu ở hồ sơ thay vì sao chép vào từng phép kiểm tra.

### Đọc kết quả kiểm chứng

- `evidence_checks` so sánh SHA-256 với nội dung S3. Cảnh báo mở và cảnh báo gộp phải có VersionId, phiên bản S3 trả về phải trùng khớp. Thiếu phiên bản trả về `unversioned` nếu hồ sơ không ghi phiên bản, hoặc `version_mismatch` nếu S3 không trả đúng phiên bản yêu cầu.
- `merged_selection_replay` kiểm tra riêng từng cảnh báo gộp theo vị trí trong `history`. Cùng nguồn và mã lần gửi xuất hiện hai lần sẽ gây lỗi `duplicate_delivery`. Tái hiện đề xuất giúp phát hiện sai lệch, không xác nhận hành động là cần thiết.
- `selection_replay` chạy lại bước chọn đề xuất ban đầu từ bản ghi gốc và so sánh với dữ liệu đã lưu. Chỉ thực hiện khi SHA-256 của chính sách khớp. Phiên bản mã chuẩn hóa và danh mục cũng có thể làm kết quả thay đổi. Khi điều tra, dùng đúng commit đã triển khai.
- `scope_consistent` cho đề xuất hành động kiểm tra lại điều kiện từ các quan sát đã lưu, chính sách và dấu vân tay mục tiêu. Với đề xuất chỉ xem xét, trường này chỉ kiểm tra phiên bản và kết quả cuối. `scope_audit_matches` so sánh với lần ghi `enriched` cuối cùng. Các đối chiếu nội bộ không chứng thực độc lập nguồn gửi hoặc trạng thái AWS trong quá khứ.
- Lệnh trả mã 2 khi kiểm chứng không đầy đủ hoặc mâu thuẫn. Không điền lại thông số cho hồ sơ cũ. Tại preflight, hồ sơ thiếu dấu vết phiên bản 2 hoặc không khớp với tham số của Step Functions sẽ dừng trước khi thay đổi tài nguyên. Kiểm tra các ca đang chờ trước khi cập nhật Lambda.
- `--events` trong chế độ ngoại tuyến sử dụng dữ kiện do người chạy cung cấp. Không dùng kết quả đó làm nhãn đúng cho chính quyết định đang kiểm tra.

Để bổ sung loại cảnh báo GuardDuty, cập nhật danh mục theo quy trình `tools.refdata`, kiểm tra ánh xạ nhãn trong bản phát hành và thử cả trường hợp tài nguyên không tương thích. Không tự thêm ngưỡng hoặc suy ra hành động từ tên cảnh báo. Đối với Wazuh, nhóm phản ứng biểu thị yêu cầu do luật gửi. Cần manifest tương ứng để đối chiếu nguồn luật trong báo cáo.


## Đối chiếu các sự cố cùng tài nguyên

Sau khi đối chiếu, có thể [lập hồ sơ điều tra và tra cứu IP](investigation.md) theo từng vụ việc.

```powershell
python -m tools.soarctl related $caseId
python -m tools.soarctl related $caseId --verify-bucket $env:EVIDENCE_BUCKET --since $startIso --until $endIso
```

Lệnh đọc các hồ sơ có cùng `resource_id` qua chỉ mục DynamoDB và lấy lịch sử từng hồ sơ. Chỉ mục có thể chậm cập nhật. `--since` lấy từ thời điểm bắt đầu, `--until` loại thời điểm kết thúc. Dùng ISO 8601 có múi giờ. Không truyền hai tham số này thì lệnh xét toàn bộ lịch sử tìm được. Báo cáo `python -m evaluation.assurance --live` xét cả bảng và đưa kết quả vào `history.correlation`.

Mỗi nhóm gồm ít nhất hai mã sự cố khác nhau. Các bản ghi gộp có định danh riêng. Trong `timeline`, tìm theo mã sự cố, nguồn, mã luật, thời điểm gốc và SHA-256. Trường `opening` phân biệt cảnh báo mở hồ sơ và cảnh báo gộp. `excluded_counts` đếm nguyên nhân loại khỏi việc đối chiếu. Một cảnh báo đủ căn cứ nhận diện nhưng chưa có hồ sơ khác cùng tài nguyên sẽ không tạo nhóm.

| Nguồn | Căn cứ nhận diện | Giới hạn |
|---|---|---|
| GuardDuty EC2 | Tài khoản, vùng và ID máy trong finding | Nhãn loại tài nguyên phải khớp danh mục đã lưu. Phạm vi EventBridge mâu thuẫn sẽ bị loại. |
| Wazuh | Tài khoản, vùng trên EventBridge và `agent.name` là ID máy | Dựa trên [cách đăng ký agent của lab](../infra/hosts/agent/install_wazuh_agent.sh). Không dùng kết quả tìm theo tên hoặc địa chỉ IP hiện tại để suy ngược quá khứ. |
| Suricata qua Wazuh | Như Wazuh, kèm `agent.ip` khớp đúng một đầu kết nối EVE | Nếu cảm biến chỉ quan sát lưu lượng đi qua thì ghi `observer_only`. |
| GuardDuty IAM | Tài khoản và ID khóa dài hạn | Loại khóa tạm thời. Tên người dùng chung không tạo liên kết. |

- `recorded_only` dùng định danh ghi trong DynamoDB kèm tham chiếu đến bản gốc. `--verify-bucket` yêu cầu đúng phiên bản S3, khớp SHA-256 và dựng lại được cùng định danh, nguồn, mã luật, lần giao và thời điểm. Bản S3 chứa phần detail. Tài khoản và vùng của vỏ EventBridge vẫn lấy từ hồ sơ đã lưu. Kiểm tra này không xác minh độc lập việc đăng ký agent.
- Không nối cảnh báo mẫu, lượt chạy mang mã khác nhau, mã giao trùng hoặc dữ liệu có mâu thuẫn. Nếu cả hai thiếu mã lượt chạy, nhóm chỉ có nghĩa là cùng tài nguyên. Không thể suy ra nguồn phát sinh thực tế. Không gán lại định danh cho hồ sơ cũ.
- `shared_peer_hashes` cho biết địa chỉ đối tác trùng giữa các nguồn trong cùng nhóm. IP và khoảng cách thời gian không tự tạo liên kết. Các giá trị băm giúp giảm lộ định danh trong báo cáo, không bảo đảm ẩn danh.
- Một nhóm có thể gồm các hoạt động hoàn toàn độc lập. Số nhóm đa nguồn không phải số cuộc tấn công. Kết quả chỉ phục vụ điều tra, không thay đổi trạng thái, quyết định hoặc phê duyệt. Khi thêm nguồn mới, xác định vai trò của máy quan sát, trường định danh, phạm vi và kiểm thử các trường hợp trùng giả trước khi cho phép liên kết.

## Kiểm tra hàng đợi lỗi

Trong báo cáo `--live`, xem `delivery.attention` và `delivery.checks`. Lệnh đọc trạng thái hai rule, đích Lambda, địa chỉ hàng đợi lỗi và số tin gần đúng theo trạng thái. Cần quyền đọc `events:DescribeRule`, `events:ListTargetsByRule`, `lambda:GetFunctionConfiguration`, `sqs:GetQueueUrl` và `sqs:GetQueueAttributes`. Kết quả `unavailable` cần kiểm tra quyền và tài nguyên. Hàng đợi rỗng không chứng minh mọi sự kiện đã đến. Đối chiếu thêm log tại nguồn, DynamoDB, S3 và Step Functions.

Cả hai tầng dùng hàng đợi `siemsoar-ingest-dlq` mã hóa, lưu tối đa 14 ngày. [EventBridge](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-rule-dlq.html) giữ sự kiện không giao được cho đích. [Lambda](https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html) giữ sự kiện bất đồng bộ khi xử lý thất bại sau các lần thử. Sự kiện mà handler chủ động trả `ignored` hoặc lỗi lưu bằng chứng đã được xử lý trong mã có thể không xuất hiện ở đây.

Nếu alarm `*-dlq-write-failed` bật, kiểm tra quyền gửi, kích thước sự kiện và log nguồn ngay cả khi hàng đợi trống. Xem `InvocationsFailedToBeSentToDlq` theo rule và `DeadLetterErrors` theo hàm. Khi thiếu điểm CloudWatch, báo cáo ghi `no_data`. Ba alarm mới có thể phát sinh chi phí.

### Đối chiếu trước khi phục hồi

Dùng bản xuất SQS đã có, dạng JSON chứa mảng `Messages` với `Body` và `MessageAttributes`. Giữ tệp ở nơi hạn chế truy cập vì nó có thể chứa log gốc. Công cụ không gọi ReceiveMessage, DeleteMessage hoặc phát lại sự kiện.

```powershell
python -m evaluation.assurance --live --dlq-export reports/messages.json --out reports/review-dlq.json
```

1. Xem `dlq_review.rows`. Thuộc tính `RULE_ARN` và `ERROR_CODE` gợi ý lỗi giao của EventBridge. `RequestID` và `ErrorCode` gợi ý lỗi xử lý Lambda. Đây chỉ là dấu hiệu từ bản xuất.
2. Với `observed_id`, đối chiếu cả vụ việc mở và bản ghi gộp, trạng thái, phiên bản S3 và lịch sử thực thi. ID trùng không chứng minh nội dung khớp hoặc workflow đã hoàn tất. Nếu thiếu execution, kiểm tra Step Functions theo case ID trước khi xử lý tiếp.
3. Với `not_observed`, kiểm tra phạm vi lịch sử, log nhận và khóa chống trùng. Giữ riêng bản ghi lỗi, mẫu, thiếu ID, mơ hồ hoặc mâu thuẫn. Không tự sửa dữ liệu gốc hay gửi lại hàng loạt.
4. Chỉ xem xét phục hồi sau khi xác minh nguồn, nguyên nhân lỗi và nguy cơ tác động lặp. Giữ nguyên định danh giao nhận. Người vận hành xác nhận kết quả bằng log và lịch sử vụ việc trước khi xử lý tin trong hàng đợi.

## Đối chiếu trạng thái workflow

```powershell
python -m evaluation.assurance --live --workflows --out reports/workflows.json
```

Quyền đọc cần có gồm `states:ListStateMachines`, `states:ListExecutions` và `states:GetExecutionHistory` cho các lượt còn chạy. Phần `workflows` không xuất ARN, token, tham số tác vụ hoặc lỗi AWS thô. Báo cáo tổng vẫn chứa dữ liệu vụ việc và cần được bảo vệ.

- Kiểm tra `inventory` trước. `unavailable` và `machine_not_found` không cho biết số lượt thực thi. Chỉ khi đọc hết các trang mới so sánh tên lượt chạy, ARN đã lưu và workflow của môi trường.
- `history_not_observed` có thể do lịch sử cũ đã hết thời hạn hoặc dữ liệu chưa đồng bộ. `unmatched_executions` liệt kê chiều ngược lại. [ListExecutions](https://docs.aws.amazon.com/step-functions/latest/apireference/API_ListExecutions.html) có độ trễ đồng bộ. Đối chiếu lại trước khi kết luận.
- `missing_execution_reference` cho biết case thiếu ARN, kể cả khi tìm thấy lượt chạy cùng tên. `execution_reference_conflict` dừng đối chiếu ca đó. Không dùng ARN lấy từ bản ghi mâu thuẫn để truy vấn lịch sử.
- `closed_with_open_case` cần kiểm tra trạng thái tài nguyên và lịch sử hành động trước khi phục hồi. `running_with_terminal_case` có thể xuất hiện khi workflow đang gửi thông báo cuối. `EXPIRED` có thể đi cùng `SUCCEEDED` khi workflow xử lý hết hạn đúng thiết kế.
- Với lượt còn chạy, công cụ đọc tối đa 50 sự kiện gần nhất theo thứ tự ngược, tắt dữ liệu vào và ra. Mốc rà soát là thời gian `TaskStarted` cộng `timeoutInSeconds` của cùng lần thử tại cổng duyệt hoặc khôi phục. `deadline_elapsed` là tín hiệu kiểm tra lại. Nếu lịch sử thiếu, có retry chưa phân định được hoặc không đọc được, công cụ không tự đặt ngưỡng.
- `recovery.record_checks` đếm từng bản ghi `manual_recovery`. Chỉ ghi `verified_with_matching_reference` khi audit có `verified=true` và SHA-256 khớp tham chiếu trạng thái trước hành động. Kiểm tra này không đọc lại S3 hay tài nguyên hiện tại. Một ca có thể có nhiều bản ghi, kể cả bản ghi chưa xác minh.

Không tự chạy lại, chuyển trạng thái hoặc khôi phục tài nguyên từ các nhãn này. Với ca lỗi, kiểm tra bằng chứng và thực hiện theo [quy trình xử lý sự cố](runbook.md).

## Kiểm tra quyền và tính toàn vẹn khi nhận cảnh báo

```powershell
python -m evaluation.iam_review --region us-east-1 --target-count 2
python -m pytest tests/unit/test_pipeline.py tests/unit/test_store.py tests/unit/test_iam_review.py
```

Chỉnh `--target-count` theo số máy đích thực tế. Lệnh đầu dùng `iam:GetRole` và `iam:SimulatePrincipalPolicy` trên các vai trò của lab. Mỗi hàng ghi hành động, phạm vi, kỳ vọng và quyết định mô phỏng. Mã thoát 1 khi có sai lệch, 2 khi chỉ còn phép thử chưa xác định, 0 khi tất cả khớp. Không đọc giá trị tham số hay ghi vào bảng. Nếu máy lab đã được tháo và vai trò không tồn tại, báo cáo ghi `unavailable`. Đây là tập phép thử chọn trước, không chứng minh toàn bộ quyền hữu hiệu hay khả năng truy cập thực tế.

| Thành phần | Phạm vi cần kiểm chứng |
|---|---|
| Host và Manager | Không đọc tham số dự án. Manager chỉ được ghi tên tham số mật khẩu quản trị Wazuh đã khai báo |
| Lambda và Step Functions | Ghi vụ việc theo `CASE#`, không ghi `RUN#` của thực nghiệm |
| Ingest | Đọc và ghi thêm `ALERT#`, `DEDUP#`. Chỉ xóa được hai loại khóa này |
| Preflight | Đọc và cập nhật thêm `BREAKER#isolation` |

Khi nhận mới hoặc gộp cảnh báo, DynamoDB ghi dấu giao nhận, khóa chống trùng, META và audit trong cùng giao dịch. Nếu trạng thái, chủ khóa hoặc bộ đếm thay đổi, luồng đọc lại trước khi thử tiếp. Tối đa 5 vòng trong một lần gọi Lambda, sau đó trả lỗi cho cơ chế thử lại. Ghi giao dịch có thể tăng chi phí DynamoDB. Ghi S3 và khởi chạy Step Functions vẫn nằm ngoài giao dịch. Luôn kiểm tra thiếu bằng chứng S3 và đối chiếu workflow sau gián đoạn.

Bài kiểm thử cục bộ dùng sự kiện giả lập, bao gồm ghi audit bị từ chối, thay đổi xen kẽ và một lô gửi lại. Để đo tải thực tế, chốt trước số lượt, nhịp gửi, tỷ lệ trùng, giới hạn chi phí và tiêu chí dừng. Ghi lại số ID duy nhất, số bản ghi audit, số workflow, độ trễ và lỗi bị giới hạn tài nguyên. Tách riêng lượt thử tải khỏi số đo độ chính xác phát hiện.

## Phân tích chỉ đọc

```powershell
python -m evaluation.analysis --verify-bucket $env:EVIDENCE_BUCKET --minutes 1440 --gap-seconds 300 --out reports/analysis.json
```

Lệnh đọc DynamoDB và các phiên bản bằng chứng trên S3. Các số trong ví dụ là tham số do người phân tích chọn. `minutes` chỉ giới hạn thống kê tiếp nhận theo giờ ghi vụ việc hoặc gộp cảnh báo. Không thấy cảnh báo trong khoảng này chưa đủ kết luận cảm biến ngừng hoạt động. `unmarked` vẫn có thể là hoạt động thử nghiệm.

* `integrity` đối chiếu toàn bộ lịch sử. `peer_pairs` chỉ ghép trực tiếp hai cảnh báo đã xác minh từ hai nguồn trên cùng tài nguyên, cùng IP đối tác, trong khoảng cách thời gian đã chọn và không mang dấu lượt thử. Liên hệ này cần người phân tích xem xét.
* `detection` tách các lượt đủ điều kiện theo SHA bản phát hành. Chỉ tính kỳ vọng bắt buộc với mã thu thập duy nhất, đúng nguồn và có metadata trong bản phát hành. Việc có metadata chưa chứng minh cảm biến đã nạp quy tắc. `hit/miss` áp dụng cho kỳ vọng phát hiện, `false_positive/quiet` cho đối chứng lành tính đã khai báo cần kiểm tra báo nhầm. Không tự chuyển quy tắc sang active.
* Thêm `--workload-zone` hoặc `--iam-prefix` để xem đề xuất từng được phép nào sẽ bị chặn nếu đổi điều kiện. Chỉ so sánh khi có bằng chứng mở vụ việc đã xác minh và dữ liệu phù hợp với cấu hình cục bộ, chính sách và workflow hiện hành. Không suy diễn tác động lên những đề xuất đã bị chặn.
* Khi chủ động tra cứu IP qua `soarctl investigate`, có thể thêm `--cache-file reports/intel.db --cache-ttl-seconds 600`. TTL là giới hạn tuổi để tái sử dụng, không phải thời hạn xóa dữ liệu. Chỉ lưu kết quả thành công đã lọc, kèm chữ ký HMAC theo khóa API, nhà cung cấp, IP và cửa sổ AbuseIPDB. Giữ tệp riêng tư. Khi hết hạn có thể phát sinh yêu cầu mới. Kết quả tra cứu không thay đổi hành động SOAR.

## Phục hồi khởi chạy

Giao dịch tạo vụ việc ghi thêm DISPATCH. Luồng DynamoDB chỉ chuyển khóa sang Lambda phục hồi. Lambda tìm execution theo tên vụ việc, đối chiếu đầu vào và lưu ARN còn thiếu. Chỉ gửi lại khi chưa tìm thấy execution, trạng thái còn NEW và cấu hình khớp. Giới hạn phục hồi là một giờ, tối đa năm lần thử lại từ stream. Bản ghi yêu cầu đặt TTL một ngày. Khi có lỗi kéo dài, kiểm tra cảnh báo Lambda, metadata lỗi stream trong ingest DLQ và `missing_execution_reference`. Không gửi lại metadata stream như một cảnh báo mới. Các bước duyệt và kiểm tra trước hành động vẫn bắt buộc.
