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

Khi duyệt hành động thật từ rule Wazuh hoặc Suricata bằng `approve` hoặc `approve_and_stop`, CLI yêu cầu `--investigation reports/review.json`, `--verify-bucket`, `--reason` và `--assessment <tệp JSON>`. Ghi đánh giá riêng sau khi đọc hồ sơ và kiểm tra bằng chứng độc lập. Tệp chứa đúng bốn trường sau.

| Trường | Căn cứ |
| --- | --- |
| `investigation_sha256` | Kết quả `(Get-FileHash reports/review.json -Algorithm SHA256).Hash.ToLowerInvariant()` |
| `activity` | Chỉ dùng `unauthorized` khi có căn cứ hoạt động trái phép |
| `necessity` | Chỉ dùng `required` khi cần tác động đến tài nguyên. Nêu lý do trong `--reason` |
| `evidence_ref` | Mã tham chiếu hồ sơ độc lập, 1–128 ký tự ASCII, bắt đầu bằng chữ hoặc số, cho phép thêm `._:/-`. Không ghi bí mật |

Nếu chưa đủ căn cứ, giữ chờ điều tra. Dùng `acknowledge` hoặc `dismiss` khi kết quả xem xét phù hợp. CLI đối chiếu lại lịch sử lượt thử trước khi duyệt. Nếu danh sách khớp thay đổi, xuất lại hồ sơ và đánh giá lại. Preflight kiểm tra điều kiện duyệt trên dữ liệu đã lưu. Hệ thống lưu đánh giá trong `approval_investigation.assessment` và nhật ký, chưa xác thực nội dung phiếu bên ngoài.

Với các trường hợp khác, người duyệt có thể thêm `--investigation reports/review.json` vào lệnh `decide` ở cổng `approval`. CLI kiểm tra vụ việc chính, bản xem trước và các trường trong `review_key`. Nếu số cảnh báo thay đổi khi ghi quyết định, cần xuất và xem lại hồ sơ. Trước khi tác động, Preflight kiểm tra lại thông tin đã duyệt và phiên bản workflow.

Giữ bản gốc tại nơi an toàn. Đối chiếu `Get-FileHash reports/review.json -Algorithm SHA256` với `approval_investigation.sha256`. Mã băm chỉ giúp đối chiếu nội dung tệp do người duyệt chọn. Nó không xác thực nguồn, độ đúng của nhận định hay độ mới của các vụ việc liên quan. VirusTotal và AbuseIPDB cung cấp dữ liệu tham khảo cho người điều tra. Điểm của hai dịch vụ không quyết định hành động.

## Mở rộng playbook

Hai mô-đun EC2 và IAM trong `tools/playbooks` khai báo đầu vào, lựa chọn phê duyệt và các bước thực thi. Đăng ký mô-đun đã rà soát trong `MODULES`. Với hành động mới, kiểm tra thêm chính sách chọn hành động, bằng chứng, quyền IAM, phạm vi tài nguyên, xác minh kết quả, khôi phục và kiểm thử cả hai chế độ chạy.

Chạy `python -m tools.gen_asl` rồi `python -m tools.gen_asl --check` để đồng bộ ASL và danh mục JSON. SHA-256 bao phủ mẫu workflow và danh mục được biên dịch. Thay đổi mã xử lý Lambda riêng lẻ có thể giữ nguyên mã băm này. Kiểm tra các vụ việc đang chờ trước khi triển khai vì phiên bản cũ có thể bị chặn ở Preflight.

## Đối chiếu thay đổi quản trị

Chỉ dùng `python -m tools.soarctl register-change <file.json>` sau khi kiểm tra phiếu đã phê duyệt và trước giờ bắt đầu. Lệnh ghi một lần theo cặp EC2 và mã thay đổi trong bảng DynamoDB của lab. Tệp JSON cần đúng các trường sau.

| Trường | Nguồn |
| --- | --- |
| `change_id` | Mã phiếu, tối đa 128 ký tự ASCII gồm chữ, số, dấu chấm, gạch ngang hoặc gạch dưới, bắt đầu bằng chữ hoặc số |
| `instance_id`, `rule_id` | EC2 và mã rule Wazuh dạng chuỗi số thuộc phạm vi thay đổi |
| `start`, `end` | Thời gian ISO 8601 có múi giờ, tính từ đầu đến trước cuối |
| `actor_field`, `actor` | Tên trường và định danh người thực hiện dự kiến. Hỗ trợ `data.audit.auid` hoặc `data.win.eventdata.subjectUserSid` |
| `subject_field`, `subject` | Tên trường và tài khoản bị tác động dự kiến. Hỗ trợ `data.dstuser`, `data.audit.acct` hoặc `data.win.eventdata.targetUserName` |

Chọn trường theo decoder và ý nghĩa của rule. Các định danh phải là chuỗi khớp nguyên văn. Nếu log không có người thực hiện, giữ thiếu. Không lấy tên tài khoản mới tạo thay cho người tạo.

Chạy `investigate` với `--verify-bucket`. Trong `change_context.deliveries`, mỗi cảnh báo Wazuh được đối chiếu theo tài khoản AWS, vùng, EC2, rule và thời gian. Khi có ứng viên, CLI kiểm tra bản gốc S3 theo phiên bản và SHA-256 trước khi so sánh hai định danh. `match` nghĩa là khớp các trường đã khai báo, `partial` là thiếu định danh, `mismatch` là có trường khác. `ambiguous` giữ nhiều ứng viên, `no_overlap` không có phiếu trong phạm vi, `unavailable` thiếu căn cứ đối chiếu. CLI đọc lại khi duyệt. Xuất lại hồ sơ cũ trước khi duyệt hành động thật từ Wazuh hoặc Suricata.

Sổ ghi danh tính AWS của người đăng ký qua STS và thời gian từ đồng hồ máy chạy CLI. Đây là khai báo của người vận hành. Người có quyền ghi trực tiếp vào bảng hoặc chỉnh đồng hồ vẫn có thể làm sai dữ liệu. Sổ chưa đồng bộ việc thu hồi phê duyệt, chưa xác thực phiếu bên ngoài và không cấp quyền phản ứng hoặc tự bỏ qua cảnh báo. Kiểm tra lại phiếu gốc ngay trước khi quyết định.

### Khi bằng chứng mâu thuẫn với đề xuất cô lập

Xem `change_context.review` trong hồ sơ CLI. Trường `recommendation` giữ nguyên `unassessed` khi không có ứng viên khớp đủ hai định danh. Giá trị `review_only` yêu cầu xem xét khi **từng** cảnh báo có đúng một phiếu khớp đầy đủ. Nếu chỉ một phần hồ sơ khớp hoặc có nhiều ứng viên trong đó có phiếu khớp, giá trị là `resolve_conflict`. Kiểm tra từng mục `deliveries` và bản gốc. Đề xuất ban đầu của workflow vẫn được giữ để kiểm toán. Không tự đóng cảnh báo.

Nếu có bằng chứng độc lập bác bỏ phạm vi đã duyệt, nêu rõ lý do trong `--reason`, ghi tham chiếu độc lập trong `evidence_ref` và thêm `--resolve-change <mã phiếu>` đúng một lần cho từng mã trong `matched_change_ids`. CLI từ chối khi thiếu, thừa hoặc lặp mã, hay dùng mã khớp làm tham chiếu. Hồ sơ duyệt lưu `approval_investigation.change_review`. Kiểm tra này ở CLI, dựa vào người duyệt xác minh nội dung nguồn bên ngoài. Nếu chưa giải quyết được mâu thuẫn, giữ chờ điều tra.
