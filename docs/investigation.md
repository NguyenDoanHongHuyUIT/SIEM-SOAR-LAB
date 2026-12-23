# Hồ sơ điều tra và tra cứu IP

Chạy từ thư mục gốc của repo bằng tài khoản AWS có quyền đọc bảng vụ việc. Lệnh `investigate` lưu một bản chụp JSON trên máy người điều tra. Lệnh không sửa trạng thái case, quyết định, log hoặc phê duyệt. Các thao tác đọc bằng chứng yêu cầu quyền đọc đúng phiên bản S3.

## 1. Xem vụ việc và chọn hồ sơ liên quan

```powershell
python -m tools.soarctl list
$caseId = Read-Host 'Case ID'
python -m tools.soarctl investigate $caseId
python -m tools.soarctl related $caseId --verify-bucket $env:EVIDENCE_BUCKET
```

`cases` giữ nguồn, luật, mức độ gốc, trạng thái, đề xuất và lịch sử thao tác. `group.timeline` chỉ chứa cảnh báo cùng tài nguyên và ngữ cảnh lượt chạy với cảnh báo mở hồ sơ. `excluded` ghi lý do thiếu căn cứ. Hồ sơ cũ thiếu định danh vẫn hiển thị lịch sử. Chỉ chọn thêm mã vụ việc sau khi xem xét bằng chứng.

```powershell
$other = Read-Host 'Related case ID'
$reason = Read-Host 'Lý do xem xét cùng nhau'
python -m tools.soarctl investigate $caseId --include-case $other --reason $reason --verify-bucket $env:EVIDENCE_BUCKET --out reports/review.json
```

Có thể lặp lại `--include-case`. Các cảnh báo mở hồ sơ phải cùng nhóm. `--out` chỉ tạo tệp mới trong thư mục đã tồn tại. Nội dung lý do được lưu nguyên văn. Không đưa bí mật vào lý do. Giữ bản chụp cục bộ, kể cả khi repo đã bỏ qua thư mục `reports/`.

## 2. Tra cứu khi được phép chia sẻ IP

Mặc định không gửi dữ liệu đến nhà cung cấp. Khi chọn tra cứu, mỗi nhà cung cấp nhận đúng một địa chỉ IP công cộng đã chọn cùng khóa API riêng của họ. Không gửi tài khoản AWS, hồ sơ, log, tệp, email hoặc mã sự cố. Đây là truy vấn GET đọc báo cáo hiện có. Không quét tài nguyên hay báo cáo vi phạm. Địa chỉ công cộng vẫn có thể là dữ liệu nhạy cảm của tổ chức. Chỉ dùng khi được phép chia sẻ.

Điền khóa qua trình quản lý bí mật hoặc nhập ẩn trong phiên PowerShell. Chỉ cần khóa cho dịch vụ được chọn. Không đặt khóa trong tham số lệnh, tệp Git hay nội dung chat.

```powershell
$env:VIRUSTOTAL_API_KEY = [System.Net.NetworkCredential]::new('', (Read-Host 'VirusTotal API key' -AsSecureString)).Password
$env:ABUSEIPDB_API_KEY = [System.Net.NetworkCredential]::new('', (Read-Host 'AbuseIPDB API key' -AsSecureString)).Password
$peer = Read-Host 'Public peer IP from the original alert'
try {
    python -m tools.soarctl investigate $caseId --verify-bucket $env:EVIDENCE_BUCKET --lookup-ip $peer --provider virustotal --provider abuseipdb --out reports/peer-review.json
} finally {
    Remove-Item Env:VIRUSTOTAL_API_KEY, Env:ABUSEIPDB_API_KEY -ErrorAction SilentlyContinue
}
```

IP phải khớp với đối tác trong cảnh báo đã kiểm tra VersionId, SHA-256 và định danh từ S3. Mẫu thử, lượt chạy có dấu hiệu mô phỏng theo `run_id`, địa chỉ riêng, địa chỉ đặc biệt, dữ liệu thiếu hoặc mâu thuẫn sẽ bị từ chối. Khi không có mã lượt chạy, người điều tra vẫn cần xác nhận nguồn sự kiện. Phạm vi EventBridge lấy từ hồ sơ như mô tả trong [đối chiếu bằng chứng](assurance.md).

## 3. Diễn giải kết quả

- [VirusTotal IP report](https://docs.virustotal.com/reference/ip-info) trả số lượng kết quả theo từng nhãn trong [last_analysis_stats](https://docs.virustotal.com/reference/ip-object) và thời điểm phân tích nếu có. Số engine gắn nhãn không phải xác suất máy bị xâm nhập. [Public API](https://docs.virustotal.com/reference/public-vs-premium-api) có giới hạn 4 yêu cầu/phút và 500 yêu cầu/ngày, kèm hạn chế sử dụng thương mại. Kiểm tra điều khoản và gói dịch vụ trước khi áp dụng ngoài lab.
- [AbuseIPDB CHECK](https://docs.abuseipdb.com/#check-endpoint) cung cấp `abuseConfidenceScore` của nhà cung cấp, tổng lượt báo cáo, số bên báo cáo và thời điểm báo cáo gần nhất nếu có. Mặc định truy vấn 30 ngày theo tài liệu. `--abuse-days` nhận 1 đến 365. Cửa sổ này tính tại thời điểm truy vấn.
- `intelligence.reports` ghi từng nguồn, endpoint, thời gian, trạng thái HTTP nếu nhận được và dấu băm phản hồi thành công. Chỉ lưu các trường cho phép. Phản hồi thô không được lưu nên không thể tái tạo nội dung chỉ từ dấu băm. Dữ liệu hiện tại không chứng minh tình trạng IP ở thời điểm cảnh báo.
- `intelligence=null` nghĩa là chưa yêu cầu tra cứu. `not_configured`, `rate_limited`, `not_found`, lỗi mạng và dữ liệu không hợp lệ đều không phải kết quả an toàn. Không tự thử lại. Mỗi dịch vụ chỉ được gọi một lần cho mỗi lệnh. Giữ bản chụp để tránh truy vấn lặp.
- Mã thoát 0 cho hồ sơ tạo thành công với mọi nguồn yêu cầu trả dữ liệu hợp lệ. Mã 2 báo tham số hoặc bằng chứng không hợp lệ, hoặc có dịch vụ chưa trả được dữ liệu. Khi chỉ một nguồn lỗi, hồ sơ vẫn giữ kết quả của nguồn còn lại. Không cộng điểm hay tự động kích hoạt phản ứng.

## Đối chiếu cảnh báo giữa các nguồn

```powershell
python -m tools.soarctl related $caseId --verify-bucket $env:EVIDENCE_BUCKET --max-gap-seconds $gapSeconds
python -m tools.soarctl investigate $caseId --include-case $other --reason $reason --verify-bucket $env:EVIDENCE_BUCKET --max-gap-seconds $gapSeconds --out reports/comparison.json
```

Người điều tra chọn `$gapSeconds` theo câu hỏi cần kiểm chứng. Giá trị là số nguyên không âm, tính cả hai biên. Bỏ tùy chọn này sẽ giữ nguyên timeline và không tạo `direct_comparison`. Lệnh `related` tìm trong chỉ mục tài nguyên. Lệnh `investigate` chỉ so sánh các vụ việc đã chọn. Khoảng cách thời gian chỉ lọc các cặp trong `links`, không thu hẹp hồ sơ hay phạm vi tra cứu IP.

Mốc so sánh là cảnh báo mở vụ việc chính. Mỗi cặp cần hai vụ việc và hai nguồn khác nhau, cùng định danh tài nguyên và cùng dấu phiên chạy, kể cả trường hợp cả hai đều thiếu dấu. Dữ liệu gốc phải khớp phiên bản, SHA-256 và các trường đối chiếu khi đọc lại S3. Phạm vi EventBridge được lưu riêng. Nếu mốc không đủ điều kiện, kết quả là `anchor_unavailable`. Không thay mốc bằng cảnh báo đến sau.

- `linked_case_count` đếm hồ sơ khác nhau trong các cặp trực tiếp. `linked_sources` liệt kê nguồn đối chiếu một lần mỗi nguồn. `same_peer_sources` chỉ giữ nguồn có ít nhất một địa chỉ đối tác trùng với mốc. Các trường này chỉ xuất hiện khi so sánh được. Nhiều nguồn có thể dùng chung dữ liệu và không chứng minh có tấn công.
- Tra `anchor_delivery_hash` và `delivery_hash` trong `timeline` để xem nguồn, mã rule, thời gian, mã băm bằng chứng và đường dẫn trường định danh.
- `delta_microseconds` âm nghĩa là cảnh báo kia xảy ra trước mốc theo thời gian nguồn. GuardDuty ưu tiên `service.eventLastSeen`, tiếp đến `service.eventFirstSeen`, rồi `createdAt`. Wazuh và Suricata qua Wazuh dùng `timestamp`. Đồng hồ các nguồn có thể lệch.
- `peer_comparison` ghi `same`, `different` hoặc `unavailable`. IP trùng không chứng minh cùng tác nhân. Hai nguồn có thể phản ánh cùng một quan sát.
- `skipped_counts` đếm các cảnh báo bỏ qua trong nhóm của mốc. `excluded` ghi riêng các bản ghi bị loại trước khi nhóm. Các liên kết chỉ dùng để điều tra, không gộp vụ việc, suy diễn liên kết bắc cầu hay kích hoạt SOAR.

## Đối chiếu playbook trước khi duyệt

```powershell
python -m tools.soarctl playbooks
python -m tools.soarctl explain $caseId
python -m tools.soarctl investigate $caseId --out reports/review.json
```

Lệnh đầu đọc danh mục cục bộ. Trong hồ sơ, `playbook_preview.possible_paths` liệt kê các nhánh có thể đi qua theo chế độ chạy và lựa chọn của người duyệt. Muốn biết bước nào đã chạy, xem nhật ký vụ việc và lịch sử Step Functions. Vụ việc cũ thiếu phiên bản hiện `unrecorded`, phiên bản khác hiện `unmatched_revision`. Hệ thống không suy diễn lịch sử từ mã hiện tại.

### Đối chiếu hoạt động và duyệt cô lập

Với Wazuh và Suricata, `activity_context.deliveries` tách cảnh báo đầu và từng lần gộp. CLI đọc lịch sử lượt thử từ DynamoDB. Một ứng viên phải có kế hoạch ghi trước, cùng EC2, nguồn, rule và thời gian sự kiện từ lúc bắt đầu đến hết khoảng chờ sau khi kết thúc. Nếu có mã lượt thử trong log, mã băm cũng phải khớp.

- `unavailable` nghĩa là thiếu điều kiện đối chiếu. `no_overlap` nghĩa là đã đối chiếu nhưng không tìm thấy ứng viên.
- `overlap` có một ứng viên. `ambiguous` giữ tất cả ứng viên, kể cả lượt có lỗi thực thi.
- `siem_timestamp_match` cho biết có cùng rule và mốc thời gian trong danh sách SIEM của lượt thử hay không. Giá trị `null` nghĩa là thiếu danh sách hoặc lỗi quan sát.

Trùng mốc thời gian chưa chứng minh quan hệ nhân quả. Chẳng hạn, rule 100110 có thể xuất hiện khi quản trị viên tạo tài khoản hợp lệ. Hãy kiểm tra tài khoản, người thực hiện và phạm vi phiếu thay đổi. `declared_malicious` chỉ mô tả kế hoạch thử. Hệ thống giữ `authorization=unknown` và `necessity=unassessed`.

Khi duyệt cô lập thật từ Wazuh hoặc Suricata, dùng CLI với `--investigation`, `--verify-bucket`,
`--reason`, `--assessment` và `--evidence-file`. Có thể dùng cùng quy trình để ghi nhận
`acknowledge` có bằng chứng mà không cô lập. Luồng GuardDuty giữ nguyên.

Đọc hồ sơ và kiểm tra một tài liệu độc lập, chẳng hạn biên bản xác nhận của quản trị viên.
Đối chiếu người thực hiện, đối tượng, thao tác và thời điểm. Không coi thiếu phiếu thay đổi,
IP trùng hoặc rule khớp là bằng chứng trái phép. Không cần đăng ký trước hoạt động.
Dùng bản đã loại bí mật và giữ nguyên bản này để kiểm tra lại. Không đưa nội dung tệp vào lý do.

Tạo tệp JSON đánh giá với đúng sáu trường dưới đây. Riêng `approve_and_stop` cần thêm
`stop_necessity` bằng `required` và `stop_reason` giải thích vì sao cần dừng máy sau cô lập.
Dùng lý do riêng, tối đa 200 ký tự in được. Lập lại đánh giá cũ chỉ có bốn trường trước khi duyệt mới.

| Trường | Căn cứ |
| --- | --- |
| `investigation_sha256` | `(Get-FileHash reports/review.json -Algorithm SHA256).Hash.ToLowerInvariant()` |
| `evidence_sha256` | `(Get-FileHash $proof -Algorithm SHA256).Hash.ToLowerInvariant()` với đúng tệp đã kiểm tra |
| `activity` | `authorized`, `unauthorized` hoặc `unknown`, do người duyệt đánh giá |
| `necessity` | `required`, `not_required` hoặc `unassessed`, đánh giá riêng với quyền thực hiện |
| `decision` | `approve`, `approve_and_stop` hoặc `acknowledge`, phải khớp lựa chọn trong CLI |
| `evidence_ref` | Mã hồ sơ độc lập, 1–128 ký tự ASCII, bắt đầu bằng chữ hoặc số, cho phép thêm `._:/-` |

Chỉ `unauthorized` cùng `required` hỗ trợ duyệt cô lập. Hoạt động trái phép vẫn có thể
không cần cô lập. Khi xác định được quyền thực hiện và `not_required`, có thể chọn
`acknowledge`. Thiếu thông tin hoặc khai báo mâu thuẫn thì giữ chờ điều tra.
Các lựa chọn ghi nhận thông thường không kèm đánh giá vẫn được giữ nguyên.

Kiểm tra trước khi gửi, với biến `$caseId` đã đặt ở trên. Lệnh này không gửi quyết định.

```powershell
$proof = Read-Host 'Local evidence file'
$decision = Read-Host 'Decision in the assessment'
$reason = Read-Host 'Reason for the decision'
python -m tools.soarctl decide $caseId --gate approval --decision $decision --investigation reports/review.json --verify-bucket $env:EVIDENCE_BUCKET --assessment reports/assessment.json --evidence-file $proof --reason $reason --check-only
```

Khi gửi quyết định, thay `--check-only` bằng `--approver` cùng mã người duyệt và xác nhận
trên terminal. CLI đọc lại lịch sử lượt thử, bằng chứng S3, phạm vi và tệp cục bộ.
Preflight đối chiếu quyết định đã lưu trước khi cho phép tác động. AWS giữ bản đánh giá,
mã băm và lý do, không nhận nội dung tệp độc lập. Không ghi bí mật vào bất kỳ trường nào.

Sau khi duyệt, chạy `python -m tools.soarctl explain $caseId --evidence-file $proof`.
`assessment_replay` kiểm tra bản đánh giá với nhật ký và trạng thái hồ sơ hiện tại.
`external_file=digest_match` chỉ xác nhận tệp khớp mã băm đã ghi. Mã thoát 2 nghĩa là
không xác minh được. Hệ thống chưa xác thực tác giả hoặc tính đúng đắn của nội dung tệp.
Hồ sơ trước nâng cấp có thể hiện `legacy_unverified`. Không tự bổ sung kết quả cho hồ sơ cũ.

Với các trường hợp khác, người duyệt có thể thêm `--investigation reports/review.json` vào lệnh `decide` ở cổng `approval`. CLI kiểm tra vụ việc chính, bản xem trước và các trường trong `review_key`. Nếu số cảnh báo thay đổi khi ghi quyết định, cần xuất và xem lại hồ sơ. Trước khi tác động, Preflight kiểm tra lại thông tin đã duyệt và phiên bản workflow.

Giữ bản gốc tại nơi an toàn. Đối chiếu `Get-FileHash reports/review.json -Algorithm SHA256` với `approval_investigation.sha256`. Mã băm chỉ giúp đối chiếu nội dung tệp do người duyệt chọn. Nó không xác thực nguồn, độ đúng của nhận định hay độ mới của các vụ việc liên quan. VirusTotal và AbuseIPDB cung cấp dữ liệu tham khảo cho người điều tra. Điểm của hai dịch vụ không quyết định hành động.

## Mở rộng playbook

Hai mô-đun EC2 và IAM trong `tools/playbooks` khai báo đầu vào, lựa chọn phê duyệt và các bước thực thi. Đăng ký mô-đun đã rà soát trong `MODULES`. Với hành động mới, kiểm tra thêm chính sách chọn hành động, bằng chứng, quyền IAM, phạm vi tài nguyên, xác minh kết quả, khôi phục và kiểm thử cả hai chế độ chạy.

Chạy `python -m tools.gen_asl` rồi `python -m tools.gen_asl --check` để đồng bộ ASL và danh mục JSON. SHA-256 bao phủ mẫu workflow và danh mục được biên dịch. Thay đổi mã xử lý Lambda riêng lẻ có thể giữ nguyên mã băm này. Kiểm tra các vụ việc đang chờ trước khi triển khai vì phiên bản cũ có thể bị chặn ở Preflight.

## Phân tích trước thông báo

`Enrich` lưu `decision_trace.triage` trước khi chuyển tới `NotifyApproval`. Xem `python -m tools.soarctl explain <case_id>` để kiểm tra dữ liệu tại thời điểm xử lý. Trong `investigate`, xem `cases[].triage`.

| Dữ liệu | Ý nghĩa |
| --- | --- |
| `origin.requested_plan` | Yêu cầu của rule hoặc ánh xạ phát hiện |
| `decision_trace.effective` | Hành động khả dụng sau kiểm tra phạm vi, vẫn cần duyệt |
| `triage.recommendation` | Hướng kiểm tra tiếp theo dựa trên dữ liệu quan sát |
| `triage.necessity` | Giữ `unassessed`. Liên kết sự kiện không xác nhận nhu cầu cô lập |
| `triage_replay` | Tính lại khuyến nghị từ bản ghi với đúng phiên bản chính sách và mã phân tích |

**Lịch sử.** Đọc tối đa một trang 20 bản ghi từ chỉ mục DynamoDB `resource-index`, xét thời gian tạo hồ sơ và mốc sự kiện trong 60 phút trước cảnh báo mở đầu. Chỉ dùng sự kiện mở hồ sơ có cùng tài nguyên đã xác định, tài khoản và vùng. Loại mẫu, lượt chạy thử có đánh dấu và dữ liệu thiếu căn cứ. Không suy ra tính độc lập của hai công cụ. Các cảnh báo gộp và log đến muộn cần xem riêng trong `investigate`.

**CloudTrail.** Đọc tối đa một trang 20 sự kiện quản trị trong cùng cửa sổ bằng `LookupEvents`. Kiểm tra vùng, tài khoản nhận sự kiện và EC2 hoặc khóa truy cập khớp. Chỉ giữ mã sự kiện, thời gian, tên thao tác, loại danh tính, mã băm principal và mã lỗi. Principal AWS không xác định người dùng hệ điều hành. Lịch sử CloudTrail có thể đến muộn. Không truy vấn cửa sổ quá 90 ngày. Xem [tài liệu API](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html).

Các giới hạn 60 phút và 20 dòng là ngân sách truy vấn của lab. Mỗi cửa sổ dùng một truy vấn chỉ mục với thời gian chờ ngắn. CloudTrail chỉ được tra cứu cho cửa sổ gần. `read` ghi kết quả trang đã đọc, `partial` còn trang tiếp theo, `unavailable` không đọc được và `not_queried` chưa truy vấn. Chỉ mục DynamoDB có thể trễ. Không thấy bản ghi không chứng minh an toàn.

Xem [đối chiếu kiến trúc và quy tắc](architecture-review.md).

Từ phiên bản 4 của chính sách kiểm tra, `verify_sources` cho biết ít nhất một truy vấn gần chưa đọc đủ, kể cả khi nguồn khác có kết quả. `review_only` áp dụng khi hai trang đã đọc xong hoặc truy vấn bị bỏ qua. Xem `input_quality` và trạng thái từng nguồn để phân biệt hai trường hợp.

`other_source_rows` đếm số dòng từ nguồn khác cho cùng tài nguyên đã đối chiếu. `shared_peer_rows` đếm số dòng trong nhóm đó có cùng mã băm IP đối tác. Những con số này chỉ mô tả phần lịch sử đã đọc. Không suy ra quan hệ nhân quả, ý đồ hoặc nhu cầu cô lập từ việc trùng IP. Lịch sử cũ giữ nguyên mã khuyến nghị ban đầu và khi phát lại bằng logic mới sẽ hiện `different_revision`.

Sổ thay đổi thủ công đã ngừng sử dụng. Không cần tạo phiếu hoặc đối chiếu mã phiếu bằng CLI. Khi duyệt hành động thật từ Wazuh hay Suricata, vẫn phải xác nhận bằng chứng độc lập, lý do và tính cần thiết. Không tự động gửi IP ra dịch vụ ngoài.

### Kiểm tra dữ liệu đầu vào và lịch sử trước đó

Từ phiên bản 2, `decision_trace.triage.input_quality` ghi điều kiện đầu tiên khiến hệ thống bỏ qua truy vấn. Xem `origin.entity.state` để biết chi tiết khi không xác định được tài nguyên.

| Trạng thái | Cách kiểm tra |
| --- | --- |
| `eligible` | Có thể tra cứu. Kiểm tra trạng thái từng nguồn sau khi đọc. |
| `sample`, `dry_run`, `trial`, `conflicting_run` | Kiểm tra cờ mẫu, chế độ chạy, mã lượt thử và xung đột. |
| `missing_entity`, `unresolved_entity`, `incomplete_subject`, `subject_mismatch` | Đối chiếu nguồn, tài khoản, vùng, mã tài nguyên và mã băm. Không tự điền cho hồ sơ cũ. |
| `rule_mismatch`, `unknown_mode` | Kiểm tra mã rule gốc và trạng thái chạy thật hay thử. |
| `time_conflict`, `invalid_time`, `invalid_window` | Kiểm tra múi giờ, thứ tự sự kiện và thời gian tạo hồ sơ. |

`baseline` lưu tối đa một trang dữ liệu của 7 ngày ngay trước cửa sổ liên kết 60 phút. Thời điểm kết thúc bị loại khỏi lịch sử cũ để không tính trùng với cửa sổ gần. Chỉ tính các lần mở hồ sơ trên cùng tài nguyên có thời gian sự kiện và thời gian ghi nhận phù hợp. Trường `source_counts` đếm theo nguồn, `same_rule` đếm trùng nguồn và rule, `days_observed` đếm các khoảng 24 giờ có hồ sơ tính từ đầu cửa sổ. Mỗi dòng có mã hồ sơ để đối chiếu. Xem `exclusions` để biết các lý do loại.

`partial` chỉ mô tả trang đã đọc. Nếu `not_queried` hoặc `unavailable`, hệ thống không báo số đếm bằng 0. Dữ liệu chỉ phản ánh các hồ sơ đã mở. Không có phép đo độ bao phủ log nên `anomaly` giữ `unassessed`. Hoạt động cũ không tự tạo liên kết gần hoặc cấp quyền phản ứng. Khi duyệt một hồ sơ cũ có phiên bản khác, đối chiếu bằng phiên bản mã đã lưu.

## Đối chiếu danh tính từ bằng chứng gốc

`soarctl investigate` với `--verify-bucket` tạo thêm `identity_context` khi đọc phiên bản S3.
Lệnh không tra cứu tài khoản ngoài, không gửi log tới nhà cung cấp và không cấp quyền phản ứng.
Để đối chiếu lần đăng nhập đã có trong hồ sơ khác, chọn hồ sơ liên quan và khoảng thời gian
dựa trên phạm vi điều tra. Ví dụ trong PowerShell sau khi đặt các biến ở phần 1.

```powershell
$gap = Read-Host 'Maximum time gap in seconds'
python -m tools.soarctl investigate $caseId --include-case $other --reason $reason --verify-bucket $env:EVIDENCE_BUCKET --max-gap-seconds $gap --out reports/identity-review.json
```

- `observations` giữ đường dẫn trường, thời gian, mã băm bản giao nhận và mã băm dữ liệu gốc.
  Chỉ đọc các hồ sơ đã chọn và các cảnh báo gộp trong đó. Không quét toàn bộ nhật ký đăng nhập.
- Với Wazuh, `data.dstuser` nằm riêng trong `destination_user_hash`. Không dùng tên đích,
  UID tiến trình, IP hay nội dung tự do của log để xác định người đăng nhập.
  Với các [bộ giải mã auditd của Wazuh](https://github.com/wazuh/wazuh/blob/v4.14.8/ruleset/decoders/0040-auditd_decoders.xml),
  dùng `data.audit.auid` và `data.audit.session`. Giá trị thiếu, sai định dạng hoặc 4294967295
  không tạo liên kết. Mã băm phiên còn phụ thuộc tài sản và mã agent.
- `prior_login_candidates` chỉ xuất hiện khi có mã phiên và người điều tra chỉ định khoảng cách.
  Bản ghi trước đó phải có cùng mã phiên, loại `USER_LOGIN` và nhóm `authentication_success`
  không kèm nhóm xác thực thất bại. Không khẳng định cùng một người vì mã phiên có thể dùng lại
  sau khi khởi động và tài khoản có thể dùng chung. Nếu luồng thu thập chưa chuyển các trường
  này vào SOAR thì không có đủ dữ liệu. Danh sách rỗng không chứng minh chưa từng đăng nhập.
- Với GuardDuty, chỉ đối chiếu [principalId của IAMUser](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_AccessKeyDetails.html)
  trên khóa IAM đã xác minh với [userIdentity trong CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html).
  Kiểm tra mã băm gồm tài khoản và principal, cửa sổ triage và bản ghi audit của bước Enrich.
  `recorded_cloudtrail` dùng dữ liệu đã ghi khi xử lý, không đọc lại log CloudTrail độc lập.
  `partial` có nghĩa là kết quả chưa bao phủ hết các trang. Không ghép IAM với UID Linux.
- Với Suricata, giữ `actor_state=unavailable` khi chỉ có dữ liệu mạng. Mọi nguồn giữ
  `authorization=unknown` và `necessity=unassessed`. Mã băm giúp đối chiếu và vẫn là dữ liệu
  nhạy cảm, đặc biệt khi miền giá trị nhỏ. Bảo quản hồ sơ chi tiết nội bộ.

Khi dùng đánh giá có bằng chứng cho Wazuh hoặc Suricata, CLI đọc lại dữ liệu định danh
và đối chiếu nhóm hồ sơ trước khi chấp nhận đánh giá. Nếu hồ sơ cũ thiếu phần này hoặc
dữ liệu thay đổi, chạy lại `investigate` rồi xem xét và lập lại đánh giá cho bản mới.
Không phát lại truy vấn VirusTotal hoặc AbuseIPDB trong bước kiểm tra.

[Bản tổng hợp của lab](../lab/identity-coverage.json) dùng `identity_coverage` từ
`python -m evaluation.analysis`. Đơn vị đếm là lần giao nhận, bao gồm cảnh báo gộp.
Các bộ đếm trường có thể cùng tăng trên một bản ghi. `missing_or_unsupported_identity`
nói về định danh tài sản trong bước đối chiếu nguồn. `unavailable` trong nhóm nguồn
cho biết bản ghi hợp lệ nhưng chưa có danh tính người thực hiện theo các trường hỗ trợ.
