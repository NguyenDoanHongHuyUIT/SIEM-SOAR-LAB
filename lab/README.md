# Kiểm chứng quyết định ứng phó

[Analyst assist, evidence checks and Bedrock](../docs/analyst-assist.md)

```mermaid
flowchart LR
    GD[GuardDuty] --> E[EventBridge]
    S[Suricata] --> W[Wazuh] --> E
    E --> L[Ingest] --> B[S3 + DynamoDB]
    L --> SF[Step Functions]
    SF --> P[Enrich + scope]
    P --> H{Human review}
    H -->|Acknowledge or dismiss| N[No change]
    H -->|Eligible approval| C[Preflight] --> R[Response + verification]
    A[Compiled ASL catalog] -. design only .-> D[Local Shuffle]
    X[Windows Sysmon JSONL via Wazuh] -. offline .-> Y[Pinned Sigma replay]
```

## Kiểm tra hành động

Nguồn Wazuh và Suricata đi qua cùng bộ kiểm tra. Ở chế độ thật, điều kiện xét duyệt nằm trong
`wazuh.response.reviewable` của policy.toml, kiểm tra chéo với metadata khi chạy test. Hiện chỉ
`wazuh:100110:ec2_isolate` có trong danh sách. Thẻ phiên bản do nguồn gửi là dấu vết, không chứng minh
bản triển khai trên máy chủ. Khi thiếu phiên bản quy tắc, phiên bản S3, hoặc điều kiện không khớp,
SOAR hạ đề xuất xuống chỉ xem xét. Việc tạo tài khoản có thể hợp lệ. Không đủ chứng cứ thì chọn
Acknowledge without containment, không gán nhãn báo nhầm nếu chưa kết luận.

[Decision replay, OPA, local semantic search](../docs/review-replay.md)

Trong hồ sơ và nhật ký `enriched`, `decision_trace.rule_review` ghi từng phép kiểm tra,
trạng thái `eligible`, `blocked` hoặc lý do `not_evaluated`. Đối chiếu `logic_sha256` với
`review_logic_sha256` của [policy-contract.json](policy-contract.json) và `policy_sha256`
với policy.toml cùng phiên bản. Thiếu cờ `truncated` hoặc `run_id_conflict` thì không đủ
điều kiện. Các phép kiểm tra này chỉ xét metadata. Chúng không xác minh nội dung bằng
chứng ngoài hoặc xác định hoạt động có trái phép hay không. Hồ sơ cũ giữ nguyên.

Để duyệt cô lập, người trực xem hồ sơ tạo bởi `soarctl investigate`. Lệnh `soarctl decide` cần thêm
`--investigation`, `--verify-bucket`, `--reason`, `--evidence-file` và [`--assessment`](../docs/investigation.md). CLI kiểm tra lại dữ liệu nguồn, quyết định và nhật ký
trước khi người trực xác nhận. Không ghi bí mật vào lý do. Phần preflight đối chiếu dấu vết duyệt trước
hành động. Thay đổi dữ liệu yêu cầu rà soát lại. Chính sách này không thay đổi đường duyệt GuardDuty.
Độ chính xác của đánh giá con người và độ tin cậy của máy chạy CLI vẫn cần được quản lý riêng.

## Shuffle cục bộ

Chạy từ thư mục gốc với Docker Compose, Python và requests.

```powershell
python lab/shuffle/lab.py up
python lab/shuffle/sync.py --initialize
python lab/shuffle/sync.py
python lab/shuffle/lab.py ps
```

Chỉ dùng --initialize lần đầu khi chưa có tài khoản. Chờ backend hoàn tất khởi tạo trước khi đăng ký.
Mở http://127.0.0.1:13001 bằng analyst@dacn.invalid. Mật khẩu ngẫu nhiên DACN_SHUFFLE_PASSWORD ở
`%LOCALAPPDATA%\dacn-shadow\shuffle.env` trên Windows. Không chia sẻ tệp. Dừng bằng
`python lab/shuffle/lab.py stop`. Giữ cả volume và tệp cấu hình riêng khi cần chạy lại.

Bản nháp chỉ chứa các đường xử lý trong playbooks.json dưới dạng chú thích và biến. Script so sánh
kết quả đọc lại với bản nguồn và từ chối bản công khai hoặc có action, trigger, branch. Không có
Orborus, Docker socket, quyền AWS hoặc dữ liệu cảnh báo. Backend và OpenSearch chỉ nối mạng nội bộ.
Chưa so sánh thời gian chạy, xử lý lỗi hoặc khả năng khôi phục. Step Functions vẫn điều phối duy nhất.

## Windows và Sigma

Cấu hình mẫu `windows/sysmon-agent.xml` cho Wazuh Agent trên Windows đã cài Sysmon. Đầu vào là JSONL
Wazuh có data.win.system và data.win.eventdata. Giữ log riêng trong reports. Dùng archives khi đo độ
bao phủ nguồn vì alerts có thể đã lọc mất sự kiện. Chưa cài agent hoặc bật thu thập lên máy cá nhân.

```powershell
python -m evaluation.sysmon_shadow --fetch --rule reports/sigma-user-add.yml
python -m evaluation.sysmon_shadow --rule reports/sigma-user-add.yml --events reports/windows.jsonl --out reports/windows-review.json
```

Bộ đọc chỉ hỗ trợ [một quy tắc SigmaHQ](https://github.com/SigmaHQ/sigma/blob/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules/windows/process_creation/proc_creation_win_net_user_add.yml)
đã ghim SHA-256. Kiểm tra chuỗi trong dữ liệu tiến trình không xác nhận tài khoản được tạo thành công.
Báo cáo chỉ giữ mã băm dòng và trạng thái so khớp. Không gửi lên AWS, không tính vào kết quả phát hiện.

### Rà soát thành phần ngày 22/12/2026

| Thành phần | Quyết định và căn cứ |
|---|---|
| Phát hiện và liên kết | Thay bộ so khớp Sysmon tự viết bằng [pySigma và SQLite của SigmaHQ](https://github.com/SigmaHQ/pySigma-backend-sqlite). Bộ chuyển đổi đọc điều kiện từ rule đã ghim. Phần tích hợp chỉ chọn đúng nguồn, gắn trường và giữ trạng thái thiếu dữ liệu. Chưa có quy tắc liên kết đa nguồn tương đương với cách kiểm tra cùng tài nguyên, phiên bản và bằng chứng hiện tại. |
| Hành vi | Giữ thống kê thực nghiệm ở chế độ quan sát. Kiểm tra AWS tại us-east-1 không thấy domain OpenSearch hay collection Serverless trong tài khoản. Điều này không loại trừ dịch vụ tự quản. Chưa có dữ liệu độc lập đủ để so sánh khả năng phát hiện bất thường. |
| Chính sách quyết định | Giữ nguồn gốc từng mục trong policy.toml. OPA có thể thực thi chính sách, còn điều kiện cho phép hành động trên tài nguyên lab vẫn phải được kiểm chứng. Không duy trì thêm một bản chính sách song song. |
| Phản ứng | Đọc cấu trúc [AWS-QuarantineEC2Instance](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/aws-quarantineec2instance.html) phiên bản 1 trong SSM. Nó tạo snapshot và gọi ModifyInstanceAttribute, không có bước hoàn tác theo từng giao diện mạng. Giữ cơ chế lưu và phục hồi nhóm bảo mật từng ENI. Step Functions đã gọi trực tiếp StopInstances và UpdateAccessKey. [Runbook thu hồi thông tin xác thực không dùng](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-aws-revoke-iam-user.html) có phạm vi rộng hơn thao tác vô hiệu hóa một khóa đã duyệt. Không chạy runbook nào. |

Cài `requirements-dev.txt` trong môi trường Python riêng. Sau khi tải rule bằng lệnh trên, chạy `python -m pytest tests/unit/test_shadow_review.py`. Bộ kiểm thử bỏ qua phép so sánh với rule thật nếu thiếu tệp đã ghim. SQLite chạy trong bộ nhớ, chỉ đọc, dùng tham số cho dữ liệu log và NOCASE cho tên gốc. Kết quả SQL NULL giữ trạng thái `insufficient_fields`. Báo cáo có phiên bản thư viện, SQLite và SHA-256 truy vấn.

So sánh từng dòng với commit `6397d34` trên 392 tổ hợp trường tổng hợp, gồm trường thiếu, sai kiểu và khác chữ hoa chữ thường. Cả hai cho 54 match, 112 no_match, 86 insufficient_fields và 140 invalid_fields, không có dòng khác kết quả. So sánh này chỉ kiểm tra tính tương thích trên tập đã chọn. Chưa có log Windows thực địa để đánh giá độ chính xác. Không đưa dữ liệu thử vào chỉ số phát hiện.

## Kế hoạch thực nghiệm

`experiment.json` khóa trước hai kịch bản và ba lần lặp mỗi kịch bản. Dùng SHA-256
`7e54d05615debd915889a51a31a8961a2fc6755298de8d038ad57719f11375ae`.
Đối chiếu 100110 trong danh sách siem_alerts của cả hai nhóm. Thiếu bản ghi quan sát thì loại khỏi
mẫu. Phân biệt tín hiệu SIEM với việc mở vụ việc và đề xuất hành động. Ba lượt mỗi nhóm chỉ phục vụ
khảo sát, không đại diện môi trường doanh nghiệp. Không dùng lịch sử trước thời điểm khóa kế hoạch.

```powershell
python -m evaluation.experiment --out reports/assessment.json assess --plan lab/experiment.json --sha256 7e54d05615debd915889a51a31a8961a2fc6755298de8d038ad57719f11375ae --bucket $env:EVIDENCE_BUCKET
```

## Phát lại log qua Wazuh trong Docker

[Kế hoạch](replay.json) có trước lần thu log. Hai dòng syslog cũ lấy từ bộ kiểm thử
rule, mỗi dòng lặp ba lần. [Kết quả](replay-result.json) ghi thời gian từ gửi vào
hàng đợi đến khi đọc được dòng JSON trong tệp cảnh báo, bao gồm chờ ghi và chu kỳ
đọc 50 ms. Mỗi lượt chỉ lấy dòng đầu tiên khớp vị trí và nội dung. Đây là kiểm tra
hồi quy trên hai đầu vào đã biết. Không tính precision, recall hoặc tỷ lệ báo nhầm
từ các lần phát lại.

1. Dùng Python với `requirements-dev.txt`. Tạo release bằng
   `python -m tools.rulesctl build --out reports/release --sha <revision>` với mã
   trong kế hoạch và nguồn rule đúng phiên bản đó. Kiểm tra SHA-256 của XML.
2. Chạy `docker run -d --network none --name dacn-replay --label dacn.trial=110 wazuh/wazuh-manager:4.14.8`.
   Đợi analysisd chạy. Dùng các bước cài XML, kiểm tra cú pháp và khởi động lại
   manager trong [CI](../.github/workflows/ci.yml), thay tên container và thư mục release.
   Không mở cổng hoặc gắn volume máy chủ. Công cụ kiểm tra mã image và XML trước khi gửi.
3. Từ thư mục gốc, chạy các lệnh dưới đây. Chọn tên tệp mới cho mỗi lần chạy.

```powershell
python -m lab.capture --container dacn-replay --out reports/capture.jsonl
python -m lab.replay reports/capture.jsonl --out reports/replay.json
python -m pytest tests/unit/test_lab_replay.py
```

Giữ riêng JSONL gốc. Đối chiếu mã băm với tệp đã lưu. Mã băm không tự chứng thực
thời điểm chạy hoặc người tạo dữ liệu. Dừng và xóa container thử sau khi thu xong.

Bộ đọc chuyển trực tiếp cả hai loại cảnh báo, kể cả rule shadow, vào hàm ingest
với S3 và DynamoDB mô phỏng. Step Functions được thay bằng hàm cục bộ. Không chạy
forwarder, enrich hoặc ứng phó. Hai hồ sơ ở đây chỉ dùng để kiểm tra ghi bằng chứng,
gộp và phát lại quyết định. Agent `000` là manager, không xác minh được EC2 đích.
Bài kiểm tra liên kết dùng dữ liệu giả lập riêng, gồm GuardDuty, Wazuh và Suricata.
Với mốc GuardDuty và cửa sổ 150 giây, Wazuh nằm đúng biên, Suricata nằm ngoài.
Đổi tài khoản của Wazuh phải loại liên kết trực tiếp còn lại.

## Đối chiếu đề xuất và kết quả ngày 21/12/2026

### Lịch sử lab trên AWS

[Báo cáo rút gọn](observations-20261221.json) dùng lệnh `assess` ở trên, bỏ tùy chọn `--bucket` khi chỉ đọc các bản ghi DynamoDB. Trong 22 lượt của hai kịch bản, 19 lượt không có cam kết hợp lệ sau khi khóa kế hoạch. Ba lượt `host-benign-service-account` có 15 dòng cảnh báo trong danh sách SIEM, gồm 6 dòng 100100, 6 dòng 100102 và 3 dòng 100112. Không thấy 100110 trong các danh sách này. Không có hồ sơ mới. Cả ba lượt đều thiếu thẻ phiên bản Wazuh trong cảnh báo. Chưa có lượt `host-useradd` đủ điều kiện.

`observations` đếm số dòng đã lưu theo mã rule. Một lượt có thể có nhiều dòng. So sánh `runs_with_alert_list` với `eligible_runs` trước khi kết luận. Thiếu danh sách thì không suy ra im lặng. Các lượt chưa mở hồ sơ không cung cấp đề xuất SOAR để chấm.

### Kết quả lịch sử khi còn dùng sổ thay đổi

[Kế hoạch](response-trials.json) ghi trước ở commit `a28459a`. [Kết quả ban đầu](response-baseline.json) ghi ở `7ae1c5e`. [Lần chạy sau](response-review.json) giữ cùng SHA-256 kế hoạch. Sáu đầu vào có cấu trúc Wazuh được tạo trong kiểm thử. Moto mô phỏng AWS, bộ chạy cục bộ thực thi các bước workflow. Mốc tháng 10 trong dữ liệu là thời gian giả lập. Không chạy Wazuh để phát hiện, không tạo tài khoản hoặc tác động tới EC2 thật.

| Tình huống | Kết quả đối chiếu | Đề xuất ban đầu | Điều tra sau nâng cấp |
| --- | --- | --- | --- |
| Quản trị theo phiếu | match | ec2_isolate | review_only |
| Thiếu người thực hiện | partial | ec2_isolate | unassessed |
| Khác người thực hiện | mismatch | ec2_isolate | unassessed |
| Hai phiếu cùng thời gian, một khớp | ambiguous | ec2_isolate | resolve_conflict |
| Không có phiếu | no_overlap | ec2_isolate | unassessed |
| Máy có thẻ bảo vệ | no_overlap | none | unassessed |

Đề xuất ban đầu vẫn lệch kỳ vọng ở tình huống quản trị theo phiếu. Máy được bảo vệ khớp kỳ vọng. Bốn tình huống chưa rõ sự cần thiết được giữ `null`. Kiểm thử xác nhận cổng duyệt từ chối khi chỉ có rule và đối chiếu đúng trạng thái. Kiểm thử đạt vẫn có thể có sai lệch trong `proposal_disagreements`. Tuyệt đối tách nhóm này khỏi chỉ số đo thực tế.

Các kết quả trên thuộc phiên bản `209eb96`. Sổ thay đổi đã được bỏ khỏi luồng hiện tại. Bộ kiểm thử vẫn dùng đầu vào tổng hợp đã khóa để kiểm tra cổng duyệt. Không so sánh các trạng thái phiếu đã bỏ với kết quả mới.

### Quản lý chính sách

1. Ghi lý do thay đổi và các kết quả kỳ vọng trước khi chạy. Giữ riêng trường hợp chưa rõ. Không sửa kết quả lịch sử để khớp mã mới.
2. Kiểm tra diff của `policy.toml`, `triage.toml`, mã phân tích và workflow. Tăng revision và ghi căn cứ cùng các SHA-256 tương ứng trong [policy-contract.json](policy-contract.json). CI kiểm tra khớp mã băm. Việc cập nhật tệp này vẫn cần người đánh giá nội dung.
3. Chạy `python -m pytest tests/unit/test_policy.py tests/unit/test_triage.py tests/unit/test_response_trials.py tests/unit/test_decision_evidence.py`. So sánh trường hợp bình thường, xung đột, thiếu dữ liệu, sai phạm vi và lỗi nguồn. Kiểm thử hồi quy không thay thế đo lường độ chính xác.
4. Dùng `explain` để xem `triage_replay`. Giá trị `match` chỉ xác nhận có thể tái tạo khuyến nghị từ dữ liệu đã lưu. Nếu `different_revision`, kiểm tra lại đúng phiên bản Git. `mismatch` yêu cầu điều tra chênh lệch. Hồ sơ cũ có thể có `not_recorded`. Giữ phê duyệt thủ công và dùng Git revert nếu phát hiện hồi quy.

### Kiểm thử liên kết qua ba nguồn

[Kế hoạch](context-trial.json) ghi trước ở `aa907b3`. Lần chạy đầu bị cổng duyệt GuardDuty từ chối vì đã có phương án phản ứng. Bản sửa `d21238e` chuyển riêng GuardDuty sang mô phỏng hết hạn và giữ nguyên kỳ vọng liên kết. [Kết quả](context-result.json) ghi nhận 0, 1 và 2 hồ sơ liên quan theo thứ tự Suricata, Wazuh, GuardDuty. Cả ba đều có chung EC2 và IP đối tác trong dữ liệu tổng hợp.

Chạy `python -m pytest tests/unit/test_triage.py tests/unit/test_context_workflow.py`. Đặt biến môi trường `CONTEXT_TRIAL_REPORT` thành đường dẫn tệp mới để lưu kết quả. Kiểm thử chạy mã xử lý qua trình thông dịch ASL cục bộ với Moto, CloudTrail trả trang rỗng mô phỏng. Bài thử kiểm tra nội dung thông báo và xác nhận không cô lập tài nguyên. Không đo chất lượng phát hiện, độ chính xác ngoài thực địa hay việc gửi thông báo thật.

## Kiểm tra FIM trên AWS ngày 22/12/2026

[Kế hoạch ghi trước](shadow-check.json) ở commit `b94295a`. [Bản ghi rút gọn](shadow-observation.json) không chứa mã tài khoản, mã máy hoặc nội dung tệp. Thời gian bên trong tệp dùng UTC.

1. Khởi động hai máy lab đã tắt sau khi đặt hẹn giờ tự tắt. Đối chiếu `StartInstances` trên CloudTrail bằng mã yêu cầu và đúng hai máy. Xác nhận Manager và Agent kết nối, Suricata hoạt động, rule 100101 ở trạng thái shadow.
2. Qua SSM, thêm một dòng duy nhất có mã phân biệt vào tệp canary đã tồn tại. Đọc SHA-256 trước và sau thay đổi. Lọc cảnh báo theo tên agent, đường dẫn và mã rule trên Manager. Cả hai mã băm trong sự kiện FIM đều khớp.
3. Sau 93,563 giây kể từ lúc ghi xong, kiểm tra chỉ mục tài nguyên, hồ sơ mở và audit gộp cảnh báo. Có một cảnh báo 100101 trong Wazuh và không có lần tiếp nhận tương ứng ở SOAR. Tắt hai máy, xác nhận trạng thái và gỡ hẹn giờ.
4. Phiên bản XML đang chạy khớp tệp S3 của `919e22e`. Con trỏ công bố là `216658d`. Hai tệp XML trùng từng byte sau khi thay chuỗi phiên bản. Giữ kết quả đối chiếu phiên bản là `mismatch`. Không suy rộng sang cấu hình khác.

Đây là phép thử một lần cho đường đi của rule shadow. Cấu hình chỉ chuyển rule active và enforce. Phiên này không kiểm chứng luồng tạo hồ sơ active, phát hiện tấn công, hiệu quả cô lập hay chất lượng cảnh báo Suricata. Mẫu 100 dòng cuối của EVE xác nhận có log gần thời điểm đo. Không dùng mốc của hai máy để tính độ trễ.

Kiểm tra lại tính nhất quán của tệp rút gọn bằng `python -m pytest tests/unit/test_validation.py`. Kiểm thử này không xác thực lại log AWS gốc.

## Đối chiếu rule active và thông báo ngày 22/12/2026

[Kế hoạch](manager-check.json) đã khóa ở commit `aaf0a8c`. [Kết quả Manager](manager-observation.json) ghi SHA-256 XML trước và sau khi đồng bộ bằng tài liệu SSM của lab. Chỉ Manager được bật. Sau khi kiểm tra cú pháp và khởi động lại dịch vụ, XML trên máy khớp bản công bố `216658d`. Hai đầu vào syslog có sẵn trong metadata được đưa qua `wazuh-logtest`. Rule 100110 trả về active và ngoại lệ 100112 trả về shadow. Không tạo tài khoản, không gửi thông báo mới. Kết quả chỉ kiểm tra decoder và rule trên Manager.

[Bằng chứng lịch sử](notification-observations.json) lấy riêng từ 10 hồ sơ Wazuh 100110 có sẵn. Cả 10 có bước Enrich trước NotifyApproval. Chín hồ sơ cũ thiếu căn cứ xác minh bằng chứng gốc. Hồ sơ ngày 18/12 có 5 cảnh báo khớp SHA-256 ở các phiên bản S3 được ghi nhận, tái tạo được lựa chọn, có audit thông báo và kết thúc EXPIRED. Phiên bản rule lịch sử là `919e22e`. Không gán kết quả này cho phiên bản vừa đồng bộ.

Chạy lại bằng quyền đọc AWS và chọn tệp đầu ra mới.

```powershell
python -m evaluation.monitoring.receipts --source wazuh --rule 100110 --out reports/notification-check.json
```

- `workflow=entered` xác nhận thứ tự hai bước trong lịch sử thực thi, chưa xác nhận người dùng đã đọc thông báo.
- `channel_accepted` lấy từ nhật ký gửi qua Slack và SNS. Trường thiếu giữ giá trị null. Công cụ không lấy nội dung thực thi Step Functions hoặc xuất mã máy và task token.
- `linked_to_notification` yêu cầu bản ghi active, chạy thật, không có cờ mẫu, đủ kiểm tra bằng chứng và ít nhất một kênh ghi nhận gửi thành công. Phép kiểm này không đánh giá độ chính xác phát hiện, không xác minh riêng từng lần nhận của người duyệt và không chứng minh phản ứng thành công.
- Nếu máy đang tắt khi công bố, đối chiếu lại XML sau khi bật. Con trỏ S3 không bảo đảm máy đã áp dụng phiên bản đó.

## Đối chứng FIM trên AWS ngày 22/12/2026

[Kế hoạch](fim-control-plan.json) được chốt trong commit `33672d7` trước khi bật hai máy lab. [Kết quả rút gọn](fim-observation.json) chỉ gồm ba lượt mới. Kịch bản `host-benign-service-account` tạo rồi xóa tài khoản dịch vụ với shell nologin. Mỗi lượt lưu kỳ vọng vào DynamoDB trước khi thực hiện, chờ 120 giây sau khi kết thúc và kiểm tra tài khoản thử đã được dọn. Phiên này tắt tự đóng hồ sơ.

| Rule | Quan sát trên Manager | Số dòng | Lượt có cảnh báo |
|---|---|---:|---:|
| 100100 | `/etc/passwd` modified | 6 | 3/3 |
| 100102 | `/etc/shadow` modified | 6 | 3/3 |
| 100112 | Ngoại lệ tài khoản dịch vụ đã dự kiến | 3 | 3/3 |
| 100110 | Không thấy trong cửa sổ đo | 0 | 0/3 |

Cả 15 dòng có cùng thẻ phiên bản đầy đủ và nhãn shadow. Đọc lại log Manager cho cùng Agent và đối chiếu với DynamoDB theo mã rule, thời gian tới mili giây và số lần xuất hiện. Đường dẫn và loại thay đổi lấy từ log Manager. Các trường này không có trong danh sách SIEM của DynamoDB. Trước và sau thử nghiệm, SHA-256 XML khớp bản công bố, Wazuh Manager và Agent đều là 4.14.9-1. Không có hồ sơ SOAR tương ứng. Ghi nhận phiên bản gói Suricata, chưa đo chữ ký mạng.

Hai rule FIM ghi nhận đúng thay đổi tệp. Nếu dùng riêng mỗi rule làm dấu hiệu tấn công, cả ba lượt bảo trì đều sẽ bị cảnh báo theo tiêu chí đã chốt. 100112 không ngăn hai rule FIM độc lập. Giữ cả hai ở shadow, không dùng riêng việc đổi tệp để đề xuất cô lập. Không áp dụng ngoại lệ cho mọi thay đổi tệp chỉ vì có một cảnh báo 100112 gần thời điểm đó.

Đây là một tình huống lặp lại trên một máy. Chưa đo khả năng phát hiện tấn công, tỷ lệ sai toàn hệ thống hay từng thao tác tạo và xóa riêng lẻ. Ba lượt cũ thiếu thẻ phiên bản vẫn được tách riêng. Báo cáo `shadow-review.json` là ảnh chụp trước phiên đo này.

Kiểm tra tính nhất quán của bản rút gọn bằng `python -m pytest tests/unit/test_validation.py -k benign_fim`. Kiểm thử dùng bản ghi lưu trong Git. Muốn đối chiếu lại dữ liệu AWS, dùng ID từng lượt trong JSON để khớp với lịch sử và chạy lại `python -m evaluation.monitoring.review --out reports/review-new.json` với đường dẫn mới.

## Đối chiếu độc lập với Linux ngày 22/12/2026

**Câu hỏi đo được** — Trong cùng khoảng thời gian, Wazuh có báo thay đổi khi thuộc tính của tệp trên Linux thay đổi không? Tên tiến trình Wazuh ghi nhận có trùng tên lệnh thực hiện không?

1. Chốt [thiết kế](fim-holdout-plan.json), [phép đo Linux](fim-reference.py) và [cách tính](../evaluation/monitoring/fim.py) ở `f7da4bb`. Chốt [12 dòng lịch sử](fim-history.json) ở `d57121a` trước thử nghiệm.
2. Trên máy cảm biến, chương trình chọn ngẫu nhiên hai vị trí để tạo rồi xóa một tài khoản dịch vụ nologin. Hai vị trí còn lại chạy `id -u`. Đo thuộc tính tệp bằng `os.stat` trước và sau từng khoảng. Không lấy nội dung tệp. Kiểm tra kết nối Agent và đồng bộ giờ ở hai đầu mỗi khoảng. Sau khi chạy, lưu riêng kết quả Linux và lấy SHA-256.
3. Chờ 120 giây. Đọc sự kiện FIM trên Manager theo máy, đường dẫn và loại thay đổi. Phần phân tích không nhận tên lệnh, trạng thái tệp từ Linux, kỳ vọng kịch bản hay nhãn tấn công. Chốt [kết quả Wazuh](fim-blind.json) ở `7e285d5` trước khi mở dữ liệu đối chứng.
4. Đối chiếu theo đường dẫn và khoảng thời gian, bao gồm đầu và loại trừ cuối. Mỗi cặp tệp và khoảng chỉ tính một lần. Nhãn thay đổi lấy từ chênh lệch thiết bị, inode, kích thước, mtime hoặc ctime. [Kết quả](fim-comparison.json) giữ cả hai lần đo và phép tính.

| Thao tác thực tế | Số tệp đổi thuộc tính | Số tệp có cảnh báo | Tiến trình Wazuh |
|---|---:|---:|---|
| Tạo tài khoản | 2 | 2 | /usr/sbin/useradd |
| Tra cứu lần 1 | 0 | 0 | — |
| Tra cứu lần 2 | 0 | 0 | — |
| Xóa tài khoản | 2 | 2 | /usr/sbin/userdel |

Cả bốn thay đổi đều được ghi nhận. Không thấy cảnh báo ở bốn cặp tệp và khoảng không thay đổi. Hai tệp cùng bị tác động bởi một lệnh, nên tám cặp không phải tám thí nghiệm độc lập. Một thay đổi tệp hợp lệ vẫn có thể dẫn tới kết luận sai nếu bị diễn giải là tấn công. Chưa đo độ chính xác phân loại tấn công, danh tính người thao tác hoặc lợi ích của việc thêm lịch sử vào quyết định SOAR.

**Cách dùng lịch sử** — Đếm số lần tiến trình đã ghi vào cùng đường dẫn trong các cảnh báo trước mốc chốt. Trong sáu dòng có tên tiến trình cho mỗi tệp, useradd và userdel mỗi loại xuất hiện ba lần. Tỷ lệ 3/6 phản ánh ba lượt bảo trì cũ, không phải xác suất an toàn. Không có lịch sử hoặc thiếu tên tiến trình thì tỷ lệ là null. Không đặt ngưỡng rủi ro. Công cụ chạy riêng ở chế độ quan sát, không thay đổi Lambda hay quyền phản ứng.

**Kiểm tra lại** — Chạy `python -m pytest tests/unit/test_fim_behavior.py`. Phép thử đối chứng bỏ toàn bộ cảnh báo khỏi bản sao đầu vào và xác nhận số lần bỏ sót tăng lên bốn. Git và SHA-256 giúp đối chiếu các bản ghi đã lưu. Cùng một người vận hành kiểm soát hai máy, chưa có bên thứ ba xác thực log gốc.

Để quan sát dữ liệu mới, chạy hai lệnh sau trong cùng ngày UTC, cùng máy và phiên bản, khi lab đã bật. Dùng tệp đầu ra mới. Công cụ chỉ đọc log hiện tại qua SSM, không tự tạo hoạt động trên máy.

```powershell
python -m evaluation.monitoring.fim_read --out reports/prior.json
python -m evaluation.monitoring.fim_read --baseline reports/prior.json --out reports/observed.json
```

Nếu log xoay vòng, phiên bản khác nhau hoặc đầu ra có thể bị cắt thì không sử dụng kết quả để kết luận. Việc lấy mẫu hai đầu có thể bỏ sót thay đổi tạm thời. Cảnh báo đến muộn có thể rơi ngoài khoảng đo. Hai máy lab đã tắt lúc 04:04 UTC.

## Kiểm tra Wazuh và ATT&CK ngày 22/12/2026

[Bản tổng hợp](wazuh-native.json) phân biệt cấu hình máy, tương quan log mẫu và bằng chứng phát hiện trên hệ thống. Các phép đo đều ở chế độ quan sát.

### SCA trên máy cảm biến

Wazuh Agent đã chạy [Security Configuration Assessment](https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/how-it-works.html) với chính sách CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0. Lấy đúng máy qua tên Agent đang kết nối, đọc cơ sở dữ liệu của Agent trên Manager ở chế độ chỉ đọc, kiểm tra SHA-256 của chính sách trên máy cảm biến và đối chiếu số dòng theo từng trạng thái. Bộ đọc phụ thuộc lược đồ Wazuh 4.14.9. Nếu lược đồ thay đổi cần kiểm tra lại trước khi sử dụng.

Trong 207 mục có 100 đạt, 101 không đạt và 6 không áp dụng. Điểm 49 là giá trị Wazuh lưu. Đây là đánh giá cấu hình của một máy. Không tự sửa máy và không dùng số mục không đạt để suy ra số cuộc tấn công. Manager lúc đầu còn lưu mốc 03:57:31 UTC trước lần khởi động. Sau đồng bộ, mốc end_scan trên Manager là 04:48:36 UTC, Agent ghi hoàn tất lúc 04:48:49 UTC. Hai đồng hồ báo cáo này không dùng để tính độ trễ. Trường usable chỉ kiểm tra tính nhất quán và thời điểm so với lần khởi động.

### Tương quan SSH

Wazuh đã có quy tắc tương quan cho hai trường hợp. Đọc [điều kiện XML](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html) trực tiếp trên Manager. Rule 5763 theo dõi 5760, rule 5712 theo dõi 5710. Cả hai có frequency 8, timeframe 120 giây và cùng IP nguồn. Rule dự án 100120 và 100121 kế thừa kết quả. Không tạo bộ đếm Python thứ hai. Cả 8 phiên wazuh-logtest độc lập với log mẫu đều đạt, gồm đối chứng dưới ngưỡng, khác nguồn và khác họ rule. Không mở kết nối SSH, không đưa các phiên này vào số liệu phát hiện thực địa.

### Độ bao phủ

Dùng cùng bộ kiểm tra thời gian, ánh xạ và phiên bản SIEM cho báo cáo shadow và ATT&CK. Muốn ghi nhận một lần phát hiện, mã phiên bản đầy đủ trong cảnh báo và hồ sơ phải trùng phiên bản của lượt thử, cùng bằng chứng mở hồ sơ đã xác minh. Chỉ có tiền tố hoặc ID ánh xạ của Suricata chưa đủ. Một lần bỏ sót ở đây là thiếu hồ sơ theo kỳ vọng bắt buộc, kể cả khi SIEM có tín hiệu.

Trong danh mục Enterprise ATT&CK 20.0 được ghim tại dự án, 14 kỹ thuật chỉ có rule shadow, T1136.001 có rule active chưa đủ bằng chứng, 691 mục chưa có ánh xạ trong metadata dự án. Có 4 rule không gán kỹ thuật. Phạm vi này không bao gồm mọi rule mặc định của Wazuh, ET Open hay toàn bộ GuardDuty. Danh mục GuardDuty ghi riêng 70 loại có ánh xạ và 141 chưa xác định. Không cộng hiệu quả cấu hình CIS hoặc log mẫu vào kết quả phát hiện.

### Chạy lại

Khi Manager và máy cảm biến đã bật, Agent kết nối và đã đồng bộ, chọn các đường dẫn mới trong thư mục reports được Git bỏ qua.

```powershell
$env:AWS_DEFAULT_REGION = "us-east-1"
python -m evaluation.monitoring.wazuh_review --out reports/native-check.json
python -m evaluation.readiness --live --verify-bucket $env:EVIDENCE_BUCKET --out reports/coverage-check.json
```

Mỗi dòng trong sca.checks gồm ID kiểm tra Wazuh, trạng thái gốc và mã mục CIS. Dùng tùy chọn `--summary` để bỏ các dòng này khi chia sẻ. Báo cáo readiness đầy đủ có định danh nội bộ, chỉ chia sẻ số liệu tổng hợp.

## Tài sản và trạng thái bảo mật của máy cảm biến ngày 22/12/2026

[Bản tổng hợp](posture.json) ghi trạng thái quan sát ở us-east-1 lúc 05:22 UTC. Đây là báo cáo đọc theo yêu cầu, không chạy trong Lambda, không thay đổi mức nghiêm trọng, quyền phản ứng hoặc cấu hình máy.

| Nguồn | Kết quả | Giới hạn |
|---|---|---|
| Wazuh Syscollector | 747 dòng gói phần mềm, 143 dịch vụ, 128 tiến trình, 1 bản ghi hệ điều hành | Dữ liệu từ các bảng trên Manager. Thời gian từng dòng có thể cũ hơn lần chạy Syscollector gần nhất. Số dịch vụ trong kho không phải số dịch vụ đang chạy. |
| [Vulnerability Detection](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html) | 3.934 tài liệu trong chỉ mục trạng thái theo ID Agent | Chỉ đếm bản ghi có sẵn, không đếm CVE duy nhất, không kiểm chứng từng phát hiện hoặc độ mới của nguồn CTI. |
| Wazuh SCA | 100 đạt, 101 không đạt, 6 không áp dụng | Dùng cùng phép kiểm tra mã băm chính sách, số dòng và mốc khởi động với báo cáo SCA. |
| Wazuh analysisd | 8.500 rule đang bật theo log khởi động | Số rule toàn Manager. Mốc log nằm trong lần khởi động hiện tại. |
| Suricata | 53.199 rule đã nạp, 0 lỗi và 0 bỏ qua theo ruleset-stats | Trên đĩa có 3 dòng alert trong siemsoar.rules, 53.195 alert và 1 drop trong suricata.rules. Đối chiếu số lượng không chứng minh từng SID đã được nạp hay có gói tin bị chặn. |

SHA-256 XML Wazuh và siemsoar.rules của dự án trùng bản công bố trên S3. Không cộng các tổng số rule thành số kỹ thuật ATT&CK. Dữ liệu thống kê không tương đương với danh sách định danh rule trong bộ nhớ.

Trong 30 hồ sơ, 24 thiếu định danh và 5 là mẫu. Một hồ sơ Wazuh có cùng tài sản được xác minh qua tài khoản, vùng, ID EC2 và bằng chứng mở hồ sơ trên S3. Đối chiếu này cung cấp trạng thái hiện tại khi điều tra lại. Không suy ngược trạng thái lịch sử hay coi cảnh báo có liên quan nhân quả đến một lỗ hổng.

### Đọc lại trong phiên lab

Dùng môi trường đã cài requirements-dev.txt. Manager và Agent cần hoạt động, kết nối và đã đồng bộ. Lệnh không tự bật EC2. Dùng đường dẫn đầu ra mới.

```powershell
$env:AWS_DEFAULT_REGION = "us-east-1"
$env:PYTHONPATH = "src/lambdas;."
python -m evaluation.monitoring.posture --out reports/posture-summary.json
```

- Mặc định bỏ qua chỉ mục lỗ hổng và loại định danh hồ sơ. Thêm `--index-count` để gửi một yêu cầu đếm cố định trên Manager bằng chứng thư quản trị cục bộ của Wazuh Indexer. Xác minh TLS với CA tại máy. Không xuất khóa, chứng thư hoặc nội dung từng phát hiện qua SSM. Quyền chứng thư rộng hơn nhu cầu đếm. Khi triển khai lâu dài cần cấp quyền đọc giới hạn cho chỉ mục này.
- Thêm `--include-cases` để lưu tham chiếu hồ sơ nội bộ. Giữ tệp trong reports, không đưa vào Git. Các phép đọc qua SSM đòi hỏi quyền chạy lệnh trên đúng hai máy lab.
- Nếu không đọc được chỉ mục, dữ liệu thiếu hoặc truy vấn lỗi, số tài liệu là null. Trạng thái scanner_started chỉ cho biết log ghi nhận khởi động. Nếu bộ đếm Suricata không có hoặc có nhiều bộ máy, báo cáo không tự cộng gộp.
- Các phép đọc diễn ra lần lượt. Báo cáo không phải ảnh chụp đồng thời của mọi nguồn. Bộ đọc phụ thuộc cấu trúc cơ sở dữ liệu Wazuh 4.14.9, đường dẫn chứng thư và múi giờ UTC của lab.

## Ngữ cảnh tài sản trước sự kiện

Khi dùng GitHub Actions lab-session để bật hoặc gia hạn lab, quy trình thử xuất bản một bản tổng hợp cho máy cảm biến. Nếu Agent và Manager chưa đồng bộ, quy trình thử lại có giới hạn rồi cảnh báo. Không chặn phiên lab khi thiếu dữ liệu. Lệnh cục bộ mặc định vẫn trả về ngay.

### Đồng bộ trong phiên lab

Cài các gói trong `requirements-dev.txt` trên máy điều khiển và dùng thông tin đăng nhập AWS của lab.
Chọn **một** trong hai lệnh sau.

```powershell
# Bật lab trong 4 giờ và theo dõi ở cửa sổ hiện tại
python -m tools.soarctl lab up --hours 4 --watch

# Hoặc gắn vào một phiên đã bật, kể cả phiên khởi động bằng GitHub Actions
python -m tools.soarctl lab watch
```

- Chế độ `watch` chỉ hỗ trợ lab mặc định `siemsoar`. Cửa sổ phải mở, máy điều khiển và phiên AWS phải còn hoạt động. Ctrl+C dừng đồng bộ, lịch tự tắt EC2 vẫn giữ nguyên. Không có tiến trình chạy nền trên GitHub hay AWS.
- Tiến trình đọc lịch tự tắt và trạng thái máy mỗi 60 giây khi chờ. Nếu gia hạn bằng `lab extend`, tiến trình đang chạy theo lịch mới. Nếu chưa theo dõi, dùng `lab extend --hours 2 --watch`. Mất lịch, đổi máy hoặc dừng một trong hai máy sẽ kết thúc đồng bộ khi kiểm tra lại.
- Đọc lần đầu ngay khi bắt đầu. Sau đó mốc đọc tiếp theo bằng thời điểm hoàn tất Syscollector cộng chu kỳ trong cấu hình agent. Nếu bản mới chưa sẵn sàng, thử lại sau 60 giây. Có thể có khoảng trống khi dữ liệu cũ hết hạn. Không kéo dài thời hạn để lấp khoảng trống.
- `published` ghi một phiên bản S3 mới. `unchanged` giữ nguyên phiên bản khi hai mốc quét và chu kỳ không đổi. Trước khi ghi, kiểm tra lại phiên, từ chối mốc cũ hơn và dùng điều kiện ETag để tránh ghi đè khi có tiến trình khác vừa cập nhật.
- `refresh_failed` ghi loại lỗi, không in log SSM. Nếu không đọc được lịch hay trạng thái máy, kiểm tra kết nối và chạy lại `lab watch`. Mốc `due` là hạn dữ liệu, không phải bằng chứng lần quét tiếp theo thành công. Không dùng chế độ này để thu thập lịch sử hồ sơ hay truy vấn chỉ mục lỗ hổng.

[Kiểm tra AWS ngày 22/12/2026](session-refresh-check.json) ghi nhận một lần thử lại thành công và một lần đọc lại cùng chu kỳ. S3 có đúng một phiên bản mới. Thử nghiệm ngắn chưa quan sát trọn hai chu kỳ Syscollector. Kiểm thử đồng hồ mô phỏng bao gồm đổi chu kỳ đọc, gia hạn phiên và thay máy.

Để cập nhật thủ công với đường dẫn đầu ra mới, chạy khi hai máy đã đồng bộ.

```powershell
$env:AWS_DEFAULT_REGION = "us-east-1"
$env:PYTHONPATH = "src/lambdas;."
python -m evaluation.monitoring.posture --publish --out reports/publication-summary.json
```

- Bản tổng hợp trong S3 chỉ chứa định danh băm theo tài khoản, vùng và EC2, mốc quan sát, số lượng, SHA-256 của chính sách CIS và chu kỳ Syscollector. Khi xuất bản mặc định bỏ qua lịch sử hồ sơ và số bản ghi chỉ mục lỗ hổng. Không đưa IP hoặc dữ liệu từng phát hiện vào S3. Dùng bucket bằng chứng có phiên bản và chính sách lưu giữ hiện hữu.
- Enrich đọc phiên bản mới nhất bên dưới `context/v1/` khi hồ sơ là EC2 hợp lệ, không phải mẫu hoặc lượt thử và bằng chứng mở hồ sơ có phiên bản. Lambda chỉ được đọc tiền tố này. Không gọi SSM hoặc nhà cung cấp bên ngoài. Đường đọc giới hạn 4096 byte, không thử lại. Không thay đổi đề xuất, quyền hay quy trình phê duyệt.
- Dữ liệu phải được quan sát và ghi lên S3 trước hoặc bằng thời điểm sự kiện. Nếu có bản mới hơn sự kiện, không lùi về bản cũ. Giới hạn sử dụng tính từ lúc Syscollector quét xong cộng chu kỳ cấu hình tại Agent. Đây là quy ước sử dụng của lab. Mốc CIS được ghi riêng. Không khẳng định mọi thuộc tính còn nguyên tại thời điểm cảnh báo.
- Khi dùng được, decision_trace.asset_snapshot lưu số liệu, thời điểm, tuổi bản tổng hợp khi sự kiện xảy ra, SHA-256 và VersionId. Lệnh soarctl explain với tùy chọn --verify-bucket đối chiếu lại đúng phiên bản. Kết quả asset_snapshot_replay độc lập với kiểm tra điều kiện phản ứng. Báo cáo notification_context phân nhóm trạng thái dữ liệu theo nguồn trên hồ sơ có audit khớp.
- Điều tra VirusTotal và AbuseIPDB vẫn yêu cầu IP được chọn rõ ràng và khớp bằng chứng đã phát lại. Mỗi phản hồi liên kết đến từng lần giao nhận cùng IP bằng mã băm. Đánh dấu thời điểm nhận phản hồi trước hoặc sau sự kiện, không suy ra danh tiếng lịch sử từ kết quả tra cứu muộn.

[Kiểm tra S3 ngày 22/12/2026](asset-snapshot-check.json) dùng dữ liệu tổng hợp thật và mốc giờ đối chứng. Đã kiểm tra từ chối dữ liệu sau sự kiện và quá hạn, khớp phiên bản và mã băm khi hợp lệ. Kiểm thử Enrich cục bộ so sánh cùng kế hoạch trước và sau khi có dữ liệu, xác nhận ghi thêm bằng chứng và giữ nguyên kết quả phản ứng. Chưa có phép đo thực địa chứng minh giảm cảnh báo sai hoặc thời gian xử lý.

## Đối chiếu liên kết giữa các nguồn

Chạy trong môi trường Python của lab với PYTHONPATH gồm src/lambdas và thư mục gốc dự án.
Báo cáo có mã hồ sơ, chỉ lưu nội bộ. Dùng đường dẫn mới cho mỗi lần chạy.

```powershell
python -m evaluation.validation --verify-bucket $env:EVIDENCE_BUCKET --max-gap-seconds 300 --out reports/link-review.json
```

Tham số 300 giây là ví dụ cho phần đánh giá lượt thử nghiệm. Phần
`notification_context.link_audit` dùng cửa sổ của chính sách triage khi gửi thông báo.
Chỉ xét cảnh báo mở hồ sơ từ nguồn khác, cùng định danh tài sản, thời điểm sự kiện
trong cửa sổ và hồ sơ được tạo không muộn hơn hồ sơ đang xét. Không nối qua trung gian.
Hệ thống đọc lại từng phiên bản S3, kiểm tra SHA-256 và dùng phạm vi tài khoản, vùng
đã ghi nhận. Loại các lượt thử nghiệm, dry-run và cảnh báo mẫu.

- `match` xác nhận nguồn, rule, thời gian và kết quả so sánh IP khớp với dữ liệu đọc lại.
  IP thiếu được ghi là `unavailable`. Kết quả này không chứng minh hai sự kiện cùng một cuộc tấn công.
- `record_mismatch`, `outside_scope` và `duplicate_record` cần kiểm tra lại bản ghi.
- `unverified_prior` thiếu cơ sở xác nhận hồ sơ trước. Xem `anchor_states` nếu chính hồ sơ đang xét thiếu bằng chứng.
- `not_recorded` là liên kết tìm thấy khi đọc lại nhưng vắng trong lịch sử lúc gửi thông báo.
  Độ trễ chỉ mục, giới hạn số dòng hoặc lỗi truy vấn có thể gây khác biệt. Xem `history_state`.
- `no_eligible_notifications` hoặc `no_comparable_links` không đủ dữ liệu để tính độ chính xác.

Báo cáo chỉ đọc, không thay đổi hồ sơ, đề xuất phản ứng hay gửi dữ liệu cho bên thứ ba.

## Thời gian xử lý và đóng góp của từng nguồn

Trong môi trường Python của lab, chạy lệnh chỉ đọc sau với tên bucket bằng chứng
và một đường dẫn mới trong thư mục reports. Báo cáo đầy đủ có mã hồ sơ và mã lượt thử, chỉ lưu nội bộ.

```powershell
python -m evaluation.analysis --verify-bucket $env:EVIDENCE_BUCKET --minutes 1440 --gap-seconds 300 --out reports/pipeline.json
```

Tham số phút lọc thống kê giao nhận gần đây. Tham số giây giới hạn khoảng cách khi tìm cặp IP.
Hai phần dưới đây dùng toàn bộ lịch sử đang lưu.

### Các mốc đo trong pipeline_times

Mỗi hồ sơ phải có đúng một bản ghi cho từng bước `case_created`, `enriched`, `notified:approval`
theo đúng thứ tự và có ít nhất một kênh Slack hoặc SNS báo thành công. Mốc cuối là lúc
ghi nhật ký sau khi gửi, chưa xác nhận người nhận đã đọc. Thời gian giữa các mốc bao gồm
cả thời gian chờ và điều phối. Dữ liệu có thể chịu ảnh hưởng của sai lệch đồng hồ nguồn.

- `audit_only` chỉ đo các khoảng nội bộ. Nhật ký cũ có thể thiếu chế độ chạy hoặc bằng chứng gốc.
- `verified_opening` đo thêm từ thời điểm sự kiện do nguồn ghi nhận khi kiểm tra lại phiên bản S3 thành công,
  biết rõ chế độ chạy và loại được mẫu thử. Mốc này có thể muộn hơn thời điểm hành vi bắt đầu.
- `listed_by_runner` có mã hồ sơ trong kết quả chạy thử. `possible_trial` khớp điều kiện liên kết
  của lab nhưng chưa rõ nguyên nhân. `no_recorded_overlap` chỉ nói rằng không tìm thấy liên kết trong lịch sử hiện có.

[Bản tổng hợp ngày 22/12/2026](pipeline-measurements.json) có 23/30 hồ sơ đo được.
Loại 5 mẫu, 1 lần dry-run và 1 hồ sơ thiếu bước làm giàu. Trong nhóm không thấy trùng lượt thử,
11 hồ sơ GuardDuty có trung vị 4,55 giây từ nhật ký tạo hồ sơ đến nhật ký gửi thông báo.
Chỉ một hồ sơ Wazuh đo được từ sự kiện gốc (10,01 giây) và hồ sơ này có thể liên quan đến lượt thử.
Không dùng một quan sát làm chuẩn hiệu năng hoặc so sánh tốc độ hai nguồn.

### Đóng góp theo lượt thử trong source_overlap

Chỉ xét lượt thử đã qua cổng kiểm tra kỳ vọng khai báo trước, yêu cầu ít nhất hai nguồn
mở hồ sơ và xác minh được bằng chứng cho mọi hồ sơ khớp yêu cầu. Tách theo kịch bản,
mã bản phát hành đã công bố và tập rule bắt buộc. Mã công bố không xác nhận phiên bản đang chạy.
Mỗi nguồn tính một lần mỗi lượt, dù có nhiều rule cùng khớp.

- `sole` chỉ nguồn này có hồ sơ khớp trong số các nguồn bắt buộc.
- `shared` có thêm nguồn bắt buộc khác cũng có hồ sơ khớp.
- `absent` không có hồ sơ khớp từ nguồn này. Chưa xác định lỗi ở khâu phát hiện hay giao nhận.

Cả 6 lượt đủ điều kiện đánh giá ban đầu chỉ theo dõi rule shadow, không có nhóm so sánh chung.
Chưa có cơ sở loại bỏ công cụ. Nhiều nguồn cùng mở hồ sơ vẫn có thể cung cấp bằng chứng khác nhau.

## Đánh giá có đối chứng

### Tín hiệu Wazuh

[Kế hoạch mới](wazuh-endpoint.json) giữ giả thuyết, hai nhóm và số lần lặp của kế hoạch cũ.
Trường `wazuh_rule` chốt rule 100110 trước khi nhận lượt thử mới. Khi tạo kế hoạch,
dùng `freeze --wazuh-rule` với mã rule có ánh xạ duy nhất. Rule phải bắt buộc ở mọi
kịch bản dương tính. Ở nhóm đối chứng, giả thuyết yêu cầu rule này im lặng.
Không tự lấy mã rule từ câu mô tả hay kết quả đã quan sát.

```powershell
python -m evaluation.experiment --out reports/controlled.json assess --plan lab/wazuh-endpoint.json --sha256 d796eebf8d419c79afd49ead47a8c43a13fe3d4eb6871a4f0ae69dbea11c87e0 --bucket $env:EVIDENCE_BUCKET
```

Lệnh chỉ đọc. Lưu kết quả chi tiết nội bộ, chọn đường dẫn mới cho mỗi lần chạy.
`controlled_detection` đếm mỗi lượt một lần dù rule lặp nhiều dòng. Tỷ lệ phát hiện và bỏ sót
dùng mẫu số là số lượt dương tính. Tỷ lệ kích hoạt trên hoạt động hợp lệ dùng số lượt đối chứng.
Khoảng tin cậy Clopper–Pearson 95% dựa trên giả định các lượt độc lập. Lặp lại trên cùng máy
có thể vi phạm giả định này. Đây là phép đo tín hiệu cụ thể trong lab.

Không tính tỷ lệ nếu thiếu hoặc dư lượt, có lượt bị loại sau khi chốt, workflow cục bộ thay đổi,
lẫn phiên bản hay thiếu bằng chứng. Danh sách trống không chứng minh bộ thu hoạt động.
Cần log có thẻ phiên bản đầy đủ khớp bản phát hành và có metadata rule trong lịch sử Git.
Mã băm kế hoạch giúp kiểm tra nội dung, không tự xác thực đồng hồ hoặc nhãn của người thiết kế.

`source_overlap` dùng hồ sơ có bằng chứng S3 và chỉ so sánh các nguồn cùng được yêu cầu
trong một lượt dương tính. Không dùng thẻ Wazuh để chứng minh phiên bản Suricata hay GuardDuty.
Khi kiểm tra ngày 22/12/2026, kế hoạch cũ có 0/3 lượt dương tính và 6/3 lượt đối chứng.
Không chọn lại ba lượt sau khi xem kết quả. Kế hoạch mới có 0/3 lượt mỗi nhóm khi chốt.

### Ảnh hưởng của dữ liệu điều tra

[Thiết kế](context-pairs-plan.json) được chốt trước khi chạy bốn điều kiện trên từng hồ sơ mô phỏng.
Dùng cùng bản sao đầu vào trước Enrich. Chỉ tạo lỗi đọc ở nguồn đang kiểm tra, giữ nguyên kiểm tra
phạm vi tài nguyên và chính sách. Lỗi đọc khác với đọc thành công nhưng không có dòng nào.
Bộ thử đối chiếu cả tham số mục tiêu với kết quả luồng xử lý thông thường.

```powershell
$env:CONTEXT_PAIRS_REPORT = "reports/context-pairs.json"
python -m pytest tests/unit/test_context_workflow.py
Remove-Item Env:CONTEXT_PAIRS_REPORT
```

[Kết quả mô phỏng](context-pairs-result.json) gồm 3 hồ sơ, mỗi hồ sơ có 4 điều kiện.
Mất lịch sử làm cả 3 chuyển sang `verify_sources`. Khi chỉ CloudTrail lỗi, Wazuh và
GuardDuty vẫn có bằng chứng về IP chung. Mọi điều kiện giữ nguyên hành động và mục tiêu.
Bộ thử kiểm tra sự phụ thuộc vào dữ liệu. Chưa có đánh giá độc lập của chuyên gia về sự cần thiết
của từng hành động. Không cộng các hồ sơ mô phỏng vào số đo thực địa.

Để kiểm chứng độc lập việc phát hiện thay đổi tệp, chạy
`python -m pytest tests/unit/test_fim_behavior.py`. Bộ thử kiểm tra mã băm bằng chứng đã lưu
và tính lại kết quả từ cảnh báo Wazuh cùng số đo metadata Linux. Phép đo chỉ xét thay đổi tệp.

## Theo dõi SSH, sudo và Linux Audit

`python -m tools.soarctl lab watch` in `auth_health` sau mỗi lần đồng bộ ngữ cảnh thành công.
Cửa sổ lấy theo chu kỳ Syscollector làm tròn lên phút, tối đa một ngày.
Nếu kiểm tra này lỗi, tiến trình in `auth_unavailable` và giữ lịch đồng bộ.
Để lấy riêng một báo cáo khi Manager và sensor đang chạy, dùng môi trường Python của lab.

```powershell
python -m evaluation.monitoring.auth --minutes 30 --out reports/auth-check.json
```

Lệnh chỉ đọc qua SSM. Không đăng nhập SSH, chạy sudo thử hay chuyển cảnh báo mới sang SOAR.
Chọn đường dẫn mới. Khoảng đo tính theo UTC, bắt đầu không sớm hơn nửa đêm và lần khởi động
gần nhất của sensor. Báo cáo tổng hợp không chứa tên người dùng, nội dung câu lệnh hay IP.

- `sensor.collector` lấy bộ đếm global của [Wazuh logcollector](https://documentation.wazuh.com/current/user-manual/reference/statistics-files/wazuh-logcollector-state.html).
  Đọc riêng số sự kiện, số dòng bị bỏ khi chuyển tới agent và số cấu hình cho mỗi đường dẫn.
  Thiếu hoặc trùng mục thì không suy ra số lần mất bằng 0. `sensor.kernel.lost` là bộ đếm
  của Linux Audit. Các bộ đếm này có thể bao trùm thời gian dài hơn cửa sổ truy vấn.
- `sensor.observed` đếm bản ghi sshd và sudo theo từng nguồn. Không cộng journald với auth.log
  vì có thể là cùng sự kiện. Số bản ghi sshd không phải số lần đăng nhập thành công.
  `session_counts` tách USER_LOGIN khỏi USER_START do sshd mở phiên PAM.
  Chỉ ghép sự kiện sudo xảy ra sau một lần mở tương ứng, cùng auid và ses hợp lệ,
  cùng lần khởi động, chưa thấy USER_END đóng phiên. Đếm USER_CMD riêng với SYSCALL.
  Một lệnh có thể sinh nhiều bản ghi. Không cộng hai cách liên kết hoặc suy ra quyền thực hiện.
  [Lần thử SSH nội bộ](ssh-session-health.json) dùng sshd tạm trong network namespace
  chỉ có loopback, PAM và một lệnh sudo chạy id dưới tài khoản nobody. Không thử đường
  truy cập bên ngoài. `session_decode_matches_raw` đếm cặp auid và ses Wazuh giải mã
  khớp với full_log trong cùng cảnh báo. Không có cảnh báo chuyển tiếp trong lần thử này.
- `sensor_to_manager` ghép bản ghi journald theo chương trình và nội dung sau khi bỏ khoảng
  trắng đầu cuối, auth.log theo nguyên dòng, Audit theo cặp thời điểm và số thứ tự sự kiện.
  Chỉ dùng mã băm có giá trị ngẫu nhiên riêng từng lượt khi chuyển kết quả qua SSM.
  Loại cặp không duy nhất khỏi phép đo thời gian. `negative_timestamp_delta` đếm chênh lệch âm.
  `clock.offset_bounds_seconds` là khoảng ước lượng so với máy điều khiển từ lúc gửi đến khi
  nhận kết quả SSM, bao gồm độ trễ mạng. `ntp` là trạng thái đồng bộ do từng máy báo.
- `manager_to_case` chỉ tìm mã giao nhận trên cùng máy trong hồ sơ SOAR khi có nhóm
  `siemsoar_active` hoặc `siemsoar_enforce`. Khớp mã chỉ xác nhận có bản ghi.
  Không thấy bản ghi có thể do lọc, độ trễ hoặc thiếu dữ liệu. Không coi đó là bằng chứng mất log.
- Chỉ đọc tối đa 16 MiB cuối mỗi tệp hiện tại và 1.001 bản ghi journal gần nhất trong cửa sổ.
  `partial` báo dữ liệu giới hạn hoặc thiếu. Quá 100 hàng đối chiếu ở một đầu thì trả
  `row_limit_exceeded`. Thu hẹp cửa sổ để thử lại. Các tệp đã xoay không được đọc.

### Kiểm tra ngày 22/12/2026

[Báo cáo thực địa](auth-health.json) gồm một lần đọc UID của nobody bằng sudo qua SSM
trong cửa sổ sau khởi động. Agent có journald và audit.log, không có mục riêng cho auth.log.
Khớp được 3 bản ghi sudo từ journald và 3 từ Linux Audit với Manager. Cả 6 nằm ngoài nhóm
chuyển sang SOAR. Không quy toàn bộ hoạt động trong cửa sổ cho một lệnh thử.
Manager chỉ đọc phần cuối tệp. Ba cảnh báo Audit có trường auid và session nhưng không có
giá trị dùng được. Chưa xác nhận được chuỗi đăng nhập SSH thật rồi sử dụng sudo.

Đã kiểm tra riêng một dòng SSH mô phỏng bằng wazuh-logtest trên Manager, nhận rule 5715
và nhóm authentication_success. Kết quả kiểm tra bộ giải mã này không nằm trong số liệu thực địa.
