# Đánh giá (Chương 6)

## Tìm mã theo chức năng

| Thư mục | Nội dung |
|---|---|
| [metrics](../evaluation/metrics/) | Điều kiện chọn lượt thử, phiên bản quy tắc, thống kê và định dạng Markdown |
| [evidence](../evaluation/evidence/) | Đọc lịch sử, đối chiếu bằng chứng, bối cảnh và liên kết giữa các cảnh báo |
| [intel](../evaluation/intel/) | Hồ sơ điều tra, tra cứu IP và bộ nhớ đệm cục bộ |
| [monitoring](../evaluation/monitoring/) | Nguồn dữ liệu AWS, trạng thái dịch vụ và đối chiếu workflow |

Các lệnh chạy từ thư mục gốc vẫn gọi cùng hàm xử lý. Mã Python tự viết cần đổi đường dẫn nếu nhập trực tiếp module đã di chuyển, ví dụ `from evaluation.evidence.provenance import read_history`.

[Xem cách đối chiếu nguồn cảnh báo, chỉ số vận hành và Shadow Mode](assurance.md).

Quy trình: chạy kịch bản lặp lại → mỗi lượt có `run_id`, **máy mục tiêu**, kỹ thuật, độc hại/lành tính và kỳ vọng (ground truth)
lưu ở `RUN#<id>` → runner đọc **mọi alert SIEMSOAR** Wazuh sinh trên máy mục tiêu trong cửa sổ chạy (`run.siem_alerts`, mọi trạng thái
vòng đời) → `evaluate` ghép case với lượt chạy (theo `run_id` nếu log mang được nó, nếu không theo **máy mục tiêu + cửa sổ thời gian**;
hai lượt chồng lấn trên cùng máy thì case bị coi là mơ hồ, không gán) → xuất `reports/<ts>/metrics.{json,md}` và `dashboard.html`.

```bash
python -m simulation.runner run-all --repeat 5         # lặp để có phân bố
python -m evaluation.evaluate --days 30      # giờ lab, chi phí, baseline lấy từ CloudTrail/GuardDuty/Cost Explorer/Pricing API
```

## Độ chính xác của đề xuất phản ứng

Trước phiên lab, khai báo `expected_plan` trong từng mục `expect` có `case: true`. Đây là lựa chọn của lab.
Với bốn kịch bản tạo hoặc kích hoạt lại tài khoản trên máy workload, lab kỳ vọng đề xuất cách ly chính máy đó
(`ec2_isolate`). Với kịch bản CloudTrail dùng khóa của người dùng mô phỏng, lab kỳ vọng vô hiệu hóa đúng khóa
(`iam_key_disable`). Dùng `none` khi kỳ vọng chỉ thông báo. Runner lưu kỳ vọng cùng lượt chạy.

`decision_quality` chấm mỗi case một lần khi đã đến trạng thái NOTIFIED và được gán nhãn TP hoặc FP theo lượt chạy.
Loại lượt lỗi quan sát, canary, mẫu, dry-run và bài thử độ bền. Sai loại phương án tính là sai. Nếu đúng loại
và có hành động, tham số phải khớp ID máy hoặc cặp người dùng và khóa IAM của lượt chạy. Thiếu dữ liệu cần thiết
thì để trống kết quả. Mẫu số chỉ gồm các case chấm được. Kết quả phản ánh đề xuất của hệ thống trước phê duyệt.

Chỉ đối chiếu đích trong lượt có bản kỳ vọng hợp lệ. Vì phép ghép theo cửa sổ thời gian
có thể đã dùng mã tài nguyên, tỷ lệ khớp đích chỉ đo tính nhất quán trong tập case ghép được. Các case ngoài tập
này và sự cố bị bỏ sót cần xem thêm ở bảng chất lượng rule.

## Chỉ số ↔ hiện thực (Bảng 4)
| Chỉ số | Cách tính | Nguồn dữ liệu |
|---|---|---|
| Detection latency per source | `case.created_at − alert.event_time` (đường ống) và `case.created_at − run.started_at` (đầu cuối), p50/p95 theo nguồn | case + run |
| Time to containment | `ISOLATED − APPROVED` (đã xác minh bằng API) | `containment_seconds` |
| Time to evidence preservation | `pre_action_state ghi xong − APPROVED` | `evidence_seconds` |
| TP/FP theo rule (**hai tầng**) | *Tầng phát hiện* (`detection_quality`, alert SIEM, kể cả rule shadow): TP = rule kỳ vọng có alert trong lượt độc hại, FN = không có, FP = mọi alert trong lượt lành tính (kể cả FP đã khai báo `false_positive: true`), **trừ** alert của rule ngoại lệ mà kịch bản lành tính khai báo là kết quả đúng (100112, 100146): báo cáo ghi riêng số lượt chúng nhận hoạt động lành tính, không tính TP/FP, "ngoài dự kiến" = alert không được dự đoán trong lượt độc hại. *Tầng case* (`rule_quality`): TP/FP như trên cho case; **vi phạm shadow** = case từ rule shadow; FN tách `fn_detection` (rule không bắn) / `fn_pipeline` (bắn nhưng không thành case) / `fn_unverified`; FP người duyệt cần kết luận `false_positive` rõ ràng | ground truth + `run.siem_alerts` |
| Cơ hội FP của rule | một lượt lành tính chỉ là cơ hội bắn nhầm của rule R khi R **có trong bản rule đang deploy** lúc đó (`run.rules_release`, tra trong lịch sử git; lượt cũ chưa ghi bản rule thì so ngày `created`). Rule chưa có lượt lành tính nào: precision ghi *chưa đo*, không ghi 1.0 | run + git |
| Khoảng tin cậy | mọi precision/recall kèm khoảng **Clopper–Pearson 95%** (chính xác, từ phân phối nhị thức): 5/5 chỉ chứng minh tỉ lệ ≥ 0,478 | `clopper_pearson` |
| Độ phủ thủ tục công khai | theo kỹ thuật: số test trong chỉ mục Atomic Red Team Linux đã ghim / số test đã chạy / số test được phát hiện; test chạy ở chế độ quan sát tính là đã chạy, chưa phát hiện | chỉ mục ART + kịch bản + run |
| ATT&CK coverage | kỹ thuật phát hiện đúng / kỹ thuật đã mô phỏng **bằng thủ tục công khai** (Atomic/Stratus/pcap Atomic); kỹ thuật do thủ tục lab tự khai báo liệt kê riêng, không tính vào tỉ lệ | metadata + run |
| Alert duplication reduction | `1 − cases / Σ alert_count` | case |
| Rule deployment lead time | `deployed_at − commit_time` | `releases/*/deployment.json` |
| Robustness under failure | pass-rate của `robust-*` (double click, lỗi giữa chừng, Slack tắt) + kiểm chứng từng bước | run |
| Case FAILED | từng case kèm lỗi (`failure_error`), nguồn gốc (lỗi robustness cố ý tiêm / lỗi vận hành thật), trạng thái an toàn được giữ và thời điểm khôi phục tay; không in tài nguyên (ID tài nguyên IAM chứa ID access key) | case |
| Operating cost per session | **thực tế** từ Cost Explorer theo tag `Project=siem-soar-lab` (cần kích hoạt tag trong Billing, dữ liệu trễ ~24 h) và **ước tính** compute từ giá niêm yết của Pricing API × giờ lab đọc từ CloudTrail (RunInstances/StartInstances/StopInstances, gồm cả lần dừng do timer) | CloudTrail, Cost Explorer, Pricing API |

## Kịch bản: thủ tục công khai, kỹ thuật không gõ tay
| Kịch bản | Thủ tục (nguồn) | Kỹ thuật (suy ra từ) | Rule kỳ vọng |
|---|---|---|---|
| `host-useradd` | Atomic T1136.001 #1 (`useradd -r`) | chỉ mục ART | 100110, 100100 (active), 100102 (shadow) |
| `host-root-group-user` | Atomic T1136.001 #6 (`useradd -g 0` + `chpasswd`) | chỉ mục ART | 100110, 100100, 100102 |
| `host-reactivate-account` | Atomic T1078.003 #9 (lock/expire/unlock) | chỉ mục ART | 100102 (100110/100100 là tác dụng phụ, `optional`) |
| `host-sudoers` | Atomic T1548.003 #5 (`Defaults !tty_tickets`) | chỉ mục ART | 100103 |
| `host-ssh-authkeys` | Atomic T1098.004 #1 | chỉ mục ART | 100104 |
| `host-ssh-credstuffing` | Atomic T1110.004 #1 (482 cặp user:pass của ART) | chỉ mục ART | 100121 |
| `net-portscan` | Atomic T1046 #2 (`nmap -sS` tới manager) | chỉ mục ART | ET 2009582 → 110101 |
| `net-malicious-ua` | Atomic T1071.001 #3 (user-agent mã độc) | chỉ mục ART | ET 2009525 → 110102 |
| `aws-stratus-cloudtrail-stop` | Stratus `aws.defense-evasion.cloudtrail-stop`, kích nổ bằng key của `lab-victim` | finding Stratus ghi trong tài liệu → CTID | `Stealth:IAMUser/CloudTrailLoggingDisabled` (case, `iam_key_disable`) |
| `host-benign-service-account` | quản trị tạo service account (lành tính) | — | ngoại lệ 100112 (100110 không được bắn); FP đã biết: 100100, 100102 |
| `net-benign-admin` | curl metadata service, trang công khai, `apt-get update` | — | FP đã biết: ET HUNTING 2034567 → 110103 |
| `host-canary-shadow` | chạm thư mục canary (lành tính) | — | 100101 (kiểm vòng đời shadow) |
| `host-benign-custom-service` | tạo service tùy chỉnh trong `/etc/systemd/system`, `daemon-reload`, chạy, gỡ | — | FP đo được (20/10/2026) và đã khai báo: 100141 (file unit do shell ghi, như Atomic) |
| `host-benign-file-housekeeping` | `chmod` thông thường, thư mục sticky (1777) và **setgid dùng chung (2775)**, `truncate`/`rm` log | — | FP đo được và đã khai báo: 100144 (`chmod 2775` trên thư mục); 100143 không bắn |
| `host-benign-admin-maintenance` | cài/gỡ gói `sysstat` (gói Ubuntu có `/etc/cron.d/sysstat`), thêm `HISTTIMEFORMAT` vào `/etc/profile.d` | — | ngoại lệ who-data **100146** (cron do `dpkg` dưới `apt-get` ghi; 100140 không được bắn); FP đã khai báo: 100142 (`profile.d`), 100145 (perl của debconf, `optional`) |
| `host-ssh-burst-existing` | thủ tục lab (sshd phụ có mật khẩu) | **tự khai**, không làm bằng chứng | 100120 |
| `xhost-portscan-target` | Atomic T1046 #2 từ sensor tới `lab-target-1` | chỉ mục ART | ET 2009582 → 110101 (trên sensor) |
| `xhost-ssh-credstuffing-target` | Atomic T1110.004 #1 từ sensor tới `lab-target-1` (`observe_on: lab-target`) | chỉ mục ART | 100121 (trên máy mục tiêu) |
| `target-useradd` | Atomic T1136.001 #1 chạy trên `lab-target-1` | chỉ mục ART | 100110 (case, cô lập máy mục tiêu) |
| 13 kịch bản `host-cron-*`, `host-systemd-service`, `host-bashrc`, `host-system-profile`, `host-history-*`, `host-read-*`, `host-enum-*`, `host-set{u,g}id` | Atomic T1053.003 #3/#4, T1543.002 #1, T1546.004 #2/#4, T1070.003 #1/#5, T1003.008 #1/#3, T1087.001 #1/#3, T1548.001 #3/#5 | chỉ mục ART | rule shadow viết từ sự kiện quan sát trên lab: 100140 (cron), 100141 (systemd), 100142 (shell start-up), 100143 (xóa/rỗng lịch sử), 100144 (SetUID/SetGID), 100145 (đọc `/etc/shadow`); `host-read-passwd`, `host-enum-*`: **không có tín hiệu phân biệt**, giữ `expect: []` |
| `host-audit-disable`, `host-audit-delete-rules` | Atomic T1685.004 #2 (`auditctl -e 0`), #1 (`auditctl -D`) | chỉ mục ART | #2 → **100147** (shadow, viết từ bản ghi `op=set audit_enabled=0` của lượt quan sát 30/10/2026); #1: **không có tín hiệu phân biệt** (giống `augenrules --load` lành tính); có thể làm syscheckd crash (wazuh/wazuh#40844) → **100148** khai báo `optional`. Cleanup nạp lại rule khi agent đã dừng (wazuh/wazuh#40844) |
| `host-health-fim-crash` | thủ tục lab: một tiến trình `sleep` và `wazuh-syscheckd` nhận SIGSEGV (sự cố của wazuh/wazuh#40844, tạo có chủ đích) | **tự khai**, không làm bằng chứng | 100148 (rule sức khỏe, shadow); `sleep` không được làm 100148 bắn |

* `infra/hosts/scripts/run_atomic.py` tự thực thi YAML Atomic theo đúng quy ước ART (thay `#{input}`, `PathToAtomicsFolder`, executor của test, kiểm `prereq_command`, tải file `src/` cùng commit). Thiếu điều kiện tiên quyết → mã 3 → *lỗi thực thi*, không phải FN. Mã thoát của lệnh atomic được ghi lại; hành vi có xảy ra hay không do `verify:` của kịch bản quyết định. Đã chạy thật trên Ubuntu 24.04 cho T1136.001 #1/#6, T1078.003 #9, T1548.003 #5, T1098.004 #1, T1110.004 #1 (thiếu sshpass → mã 3).
* `simulation/catalog.py` kiểm từng kịch bản với nguồn ghim: GUID phải thuộc đúng kỹ thuật trong chỉ mục ART (cùng commit), finding của Stratus phải đúng finding mà trang Stratus ghi và là loại *active* trong danh mục AWS, pcap phải có trong `rules/pcaps/provenance.json`. Kỳ vọng phải trỏ tới rule có thật, khớp trạng thái vòng đời, và kỹ thuật của kịch bản phải liên quan tới nhãn ATT&CK của rule (nếu không, lint báo "mapping hoặc kỳ vọng sai").
* Sau lượt **lành tính**, runner chỉ tự đóng mẫu GuardDuty đúng kịch bản và có cờ mẫu của nhà cung cấp. Trùng thời gian hay máy đích không cho phép tự đóng sự cố.
* Không còn rule khớp marker do chính kịch bản ghi (`100130` đã bị xóa). Cơ chế `canary: true` của bộ đánh giá vẫn có cho trường hợp ai đó thêm rule như vậy: nó chỉ được báo riêng, không tính TP/FP/FN hay ATT&CK coverage. Tính sống của pipeline được kiểm bằng GuardDuty sample finding của AWS (`aws-guardduty-sample`, `pipeline_only`).
* **Kịch bản shadow phải chứng minh rule đã bắn.** `case: false` một mình sẽ PASS cả khi rule hỏng. Runner hỏi manager (`alerts.json`, qua SSM) và ghi `run.observed`; `evaluate` chỉ tính `shadow_ok` khi alert thật sự có, `shadow_missed` (và FN nếu kịch bản độc hại) khi không, `shadow_unverified` khi chưa ai kiểm.
* **Lượt chạy lỗi thực thi** (SSM/atomic/Stratus lỗi, lệnh `verify:` thất bại) mang `execution_error` và bị loại khỏi FN, coverage; **case từ GuardDuty sample** (`sample: true`) bị loại khỏi TP/FP và độ trễ.

## Baseline (6.3)
Baseline = GuardDuty gửi email mặc định + người tự cách ly bằng AWS Console. **Đo, không giả định, không bấm giờ tay**: `evaluation/monitoring/sources.py` lấy các GuardDuty finding thật (loại sample), tìm lệnh cách ly đầu tiên của một **người** (CloudTrail: `ModifyInstanceAttribute`, `StopInstances`, `UpdateAccessKey` … bởi principal không phải role của SOAR) trên đúng tài nguyên trong 6 giờ sau finding, và đếm các lệnh thay đổi trạng thái (`readOnly=false`) của người đó trong khoảng đó = số thao tác thủ công. Chỉ tính lệnh gọi từ **Console** (CloudTrail `sessionCredentialFromConsole = "true"`, [tài liệu AWS](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)). Lệnh của script cùng credential, ví dụ runner xóa key cũ của `lab-victim` trước mỗi lượt Stratus, không phải người phản ứng với cảnh báo. Cần các buổi diễn tập người thật cách ly bằng Console, lặp ≥ 5 lần: chạy `aws-stratus-cloudtrail-stop`, **không** bấm thẻ Slack, khi có cảnh báo thì vô hiệu key trong IAM Console. Không có đường nhập số bấm giờ tay.
`evaluate` so **cùng một khoảng**: từ lúc phát hiện sẵn sàng (baseline: finding được tạo; SOAR: case được tạo từ finding) đến khi ngăn chặn xong. Cả hai đều gồm thời gian người phản ứng. `containment_seconds` (từ lúc duyệt) chỉ là bước tự động, không dùng để so. Số thao tác: baseline đếm lệnh Console thay đổi trạng thái; SOAR đếm quyết định trên chính case (`approved_at`, `restoring_at`, …).

## Tiêu chí thành công (6.4) ↔ kiểm tra
| Tiêu chí | Kiểm tra |
|---|---|
| Kịch bản được phát hiện và xử lý end-to-end | `aws-stratus-cloudtrail-stop` (case + vô hiệu key IAM) ngay từ đầu; `host-useradd`, `host-root-group-user` (case + cách ly EC2) sau khi promote 100110/100100 lên active |
| Rule lifecycle shadow/active/rollback | rule shadow (100102-100104, 100120/100121, ET 110101-110103) có alert nhưng không case; promote `rulesctl promote suricata-2009525 active` khi `detection_quality` cho thấy TP mà không FP, rollback bằng `git revert` |
| Phê duyệt chỉ một kết quả hợp lệ | `robust-double-click`; test `test_slack_endpoint_happy_path_and_double_click` |
| Isolation và restore có xác minh | `verify` bằng API; `restore.validate` (hash evidence, drift, alert mới) |
| Lỗi kết thúc ở trạng thái an toàn | `robust-mid-failure`; test fail-safe |
| Audit đủ để đối chiếu | bảng audit mỗi case + `export_evidence` (MANIFEST sha256) |


## Đọc dashboard

Mở `dashboard.html` trong thư mục báo cáo sau khi chạy `python -m evaluation.evaluate`.
Dùng `--since` với thời điểm bắt đầu phiên theo ISO 8601 để tách phiên mới khỏi lịch sử.
Chế độ `--offline cases.json runs.json` cũng xuất HTML. Trang chạy tại máy, không gửi dữ liệu ra ngoài.
Đây là ảnh chụp dữ liệu tại thời điểm tạo báo cáo. Chạy lại lệnh để cập nhật. Giữ tệp nội bộ vì có mã case và mã lượt thử.

- Chọn **Cảnh báo SIEM** hoặc **Case SOAR** để xem riêng hai tầng. Tìm mã luật để so sánh trên cùng bộ lọc.
  F1 tính từ số đếm gốc theo công thức `2TP / (2TP + FP + FN)`. Nếu Precision hoặc Recall chưa đo được thì F1
  để trống. Tầng case cộng báo sai do người duyệt và vi phạm shadow vào FP. Tầng SIEM cần lượt lành tính khi luật đã triển khai.
- Trong **Sự cố**, lọc **Đề xuất sai** để tìm đề xuất sai phương án hoặc sai đích.
  Chọn **Chưa chấm** để xem lý do. So sánh yêu cầu ban đầu, phương án sau kiểm tra phạm vi và kỳ vọng đã ghi trước.
  Các bộ lọc chỉ tác động tới bảng tương ứng. Số liệu tổng quan luôn giữ nguyên phạm vi báo cáo.
- Dùng `python -m tools.soarctl explain <case_id> --verify-bucket <bucket>` để đối chiếu bằng chứng thực tế.
  Có mã băm khác với đã kiểm tra đúng phiên bản bằng chứng.
- Sáu tình huống GuardDuty tổng hợp trong `tests/unit/test_dashboard.py` kiểm tra chính sách ban đầu và tham số đích.
  Chúng không chạy hành động trên AWS và không đóng góp vào điểm chính xác thực nghiệm.

## Dashboard vận hành trên máy cá nhân

Chạy từ thư mục gốc của kho mã với môi trường Python của dự án và hồ sơ AWS có quyền đọc bảng DynamoDB của lab.

```powershell
$env:AWS_DEFAULT_REGION = "us-east-1"
python -m evaluation.live
```

Mở http://127.0.0.1:8765/ trên cùng máy. Dùng `--port` để đổi cổng và `--since 2026-12-15T07:53:08Z` để giới hạn khoảng phân tích.
Biến `CASES_TABLE` chọn bảng, mặc định là `siemsoar-cases`. Nhấn Ctrl+C tại cửa sổ chạy lệnh để dừng.
Trang chỉ đọc, không cung cấp API phê duyệt hoặc khôi phục. Dịch vụ chỉ lắng nghe trên IPv4 loopback,
không có bước đăng nhập riêng. Chỉ dùng trong phiên máy tin cậy và không chuyển tiếp cổng ra mạng.

Khi tab đang hiển thị, trang cập nhật mỗi 30 giây và tạm dừng khi đang xem chi tiết. Mỗi lần hết bộ nhớ đệm
25 giây, yêu cầu mới quét bảng DynamoDB theo trang. Việc này tiêu thụ dung lượng đọc và có thể phát sinh chi phí.
Bộ lọc thời gian chỉ giới hạn phân tích sau khi đọc. Việc quét không phải ảnh chụp nguyên tử, vì vậy một thay đổi
đang ghi có thể xuất hiện ở lần cập nhật tiếp theo. Nếu mất kết nối, trang giữ dữ liệu cũ và báo lỗi.
Bản HTML ngoại tuyến không truy vấn AWS.

- **Sự cố** cho phép lọc theo trạng thái. Chọn một dòng để xem diễn biến và mở **Nhật ký**. Bảng ghi riêng yêu cầu ban đầu,
  phương án sau kiểm tra phạm vi, kỳ vọng và kết quả so sánh đích. Số phương án khớp chưa đảm bảo tài nguyên đích khớp.
  Lịch sử hiển thị hành động, thời điểm, loại tác nhân và kênh. Dùng `soarctl explain` khi cần định danh trong hồ sơ gốc.
  Không dùng chính sách hiện tại để suy đoán lý do bị thiếu trong hồ sơ cũ.
- **Kiểm chứng khôi phục** phân biệt xác minh tại lúc xử lý, nhật ký cũ có xác nhận và bằng chứng tắt chạy thử,
  mô phỏng, xung đột, thiếu dữ liệu và chưa hoàn tất. Kết quả không chứng minh trạng thái tài nguyên hiện tại.
- **Báo động giả** nhóm lượt lành tính theo kịch bản và phiên bản được lưu trên lượt thử. Đếm tối đa một lần mỗi luật
  trong một lượt, tách cảnh báo ngoại lệ đúng kỳ vọng. Đối chiếu số lượt thử và trạng thái triển khai trước khi sửa luật.
  Phiên bản do runner đọc từ S3 có thể khác bản trên máy nếu lần cài đặt bị bỏ qua. Lệnh `soarctl feedback` bỏ qua case mẫu.


### Đối chiếu dữ liệu

Tab **Vận hành** kiểm tra từng dịch vụ AWS riêng, lưu kết quả 120 giây. Trạng thái EC2 không xác minh tiến trình
Wazuh hay Suricata. Nhật ký, danh sách và chi tiết dùng cùng bản ghi, giữ nguyên mã hành động và tiêu đề.
Không xuất toàn bộ payload, định danh người duyệt hay tham số hành động. Tiêu đề có thể chứa tên máy hoặc mã
tài nguyên. Giữ báo cáo trong phạm vi nội bộ.

Đặt biến môi trường `EVIDENCE_BUCKET` khi chạy `evaluation.live` hoặc `evaluation.evaluate` trực tuyến để đối chiếu S3 cho cảnh báo mở hồ sơ và cảnh báo gộp có đủ dữ liệu.
Cần quyền đọc đối tượng và phiên bản tương ứng, có thể phát sinh phí. Bộ nhớ đệm giữ tối đa 512 kết quả theo khóa,
phiên bản, SHA-256 và nguồn trong tiến trình. Khởi động lại để đọc lại bản không ghim phiên bản. Nếu có mã băm,
phải khớp trước khi dùng tiêu đề. So khớp ID sự kiện và luật trước khi hiển thị. Khi tiêu đề khác, giữ cả hai.
Chỉ ưu tiên tiêu đề S3 khi có phiên bản, SHA-256 khớp và không có xung đột eventLastSeen.
Với hồ sơ còn lại, trang dùng `case.title` hoặc hiển thị rõ `rule_id`. Bản không ghim phiên bản chỉ chứng minh
giá trị đọc được khi truy vấn. Với mỗi cảnh báo gộp, đọc riêng nguồn, tiêu đề, mã giao nhận và tham chiếu bằng chứng từ nhật ký.
Không lấy thông tin của cảnh báo mở hồ sơ để điền vào bản ghi thiếu.

Trong **Sự cố**, lọc **Chuỗi cảnh báo** để tìm hồ sơ thiếu bằng chứng hoặc có chênh lệch.
Mã tra cứu là phần đầu SHA-256 của nguồn và mã giao nhận. Hệ thống so sánh toàn bộ mã băm khi tìm bản trùng
trong một hồ sơ. Trạng thái khớp toàn bộ cần một mốc mở, số cảnh báo khớp, mã giao nhận riêng biệt,
bằng chứng đúng phiên bản và SHA-256 cùng các trường nguồn khớp. Thiếu quyền đọc, bằng chứng bị cắt hoặc
bản ghi cũ thiếu trường đều chưa được xác minh. Chênh lệch loại hồ sơ khỏi điểm đề xuất.
Khớp bằng chứng không chứng minh mọi cảnh báo gộp có cùng nguyên nhân.

### Bản kỳ vọng trước thử nghiệm

Với mọi lượt đo phát hiện, kể cả khi danh sách luật kỳ vọng rỗng, runner ghi hàng `RUN#<id> / EXPECTATION` bằng thao tác có điều kiện
trước khi chạy. Nếu không ghi được, lượt thử dừng trước khi thực thi. Chế độ dry-run không ghi.
Hàng kết quả `META` được lưu riêng. Báo cáo đối chiếu mã lượt, kịch bản, danh sách kỳ vọng và thời điểm
ghi so với lúc bắt đầu. Đối chiếu cả nhãn lành tính hoặc độc hại, loại lượt, phạm vi, cờ canary và kỹ thuật.
Thiếu bản độc lập, ghi muộn hoặc bị sửa thì loại lượt khỏi điểm SIEM, SOAR, độ bao phủ và điểm đề xuất.
`trial_eligibility` đếm từng lý do loại. Lượt đủ điều kiện vẫn cần quan sát được để tính điểm SIEM.
Dữ liệu mẫu, kiểm thử luồng, canary và thử độ bền chỉ phục vụ kiểm thử chức năng.
Nhãn của lượt thực nghiệm không xác nhận sự cố ngoài thực tế là tấn công.
Bản ngoại tuyến cần trường `predeclared` tương ứng với hàng độc lập. Không điền ngược từ kết quả.
Điều kiện ghi tránh ghi đè qua runner. Người có quyền sửa trực tiếp bảng vẫn có thể thay đổi dữ liệu.
Đích đối chiếu lấy từ kết quả lượt chạy, tách khỏi kỳ vọng phương án.
Thống kê luật vẫn dùng quy tắc ghép thực nghiệm theo cửa sổ. Điểm đề xuất dùng điều kiện chặt hơn ở bảng dưới.

### Đọc nhanh

- **Sự cố** ưu tiên các hồ sơ đang xử lý. Chọn thẻ tổng hợp để lọc, mở từng dòng để xem đề xuất và bằng chứng.
  Nhóm lỗi và hết hạn gồm cả sự cố cũ. Thời gian trên danh sách dùng giờ Việt Nam, nhật ký giữ mốc thời gian gốc.
- **Đánh giá** hiển thị độ chính xác, thời gian xử lý và kết quả khôi phục.
- **Luật phát hiện** cho phép chuyển giữa SIEM và SOAR. Mở mục báo động giả để so sánh theo phiên bản luật.


### Nguồn gốc và kết luận

Bộ lọc **Mọi nguồn gốc** chỉ thay đổi danh sách sự cố. Bốn bộ đếm trạng thái và các tab còn lại bao quát cả phạm vi báo cáo.
Chọn **Thực nghiệm** để xem chung mẫu thử và các sự cố gắn với mô phỏng. Chọn **Chưa xác minh** để rà soát
những sự cố chưa liên kết được với thử nghiệm. Không coi nhóm này là tập các cuộc tấn công thật.

| Dữ kiện của cảnh báo mở hồ sơ | Cách hiển thị |
|---|---|
| GuardDuty cung cấp cờ mẫu | Mẫu thử, kể cả khi không tìm được lượt chạy |
| Mã lượt thử trực tiếp khớp duy nhất, nguồn và mã luật có đúng một kỳ vọng, không có xung đột đích hoặc tác nhân | Gắn với mô phỏng |
| Trùng tác nhân xử lý, máy đích, cửa sổ và luật hoặc đích duy nhất khớp luật, thiếu mã lượt thử | Chưa xác minh |
| Chỉ trùng thời gian, xung đột mã, nhiều lượt cùng khớp, thiếu dữ liệu hoặc lỗi quan sát | Chưa xác minh |

Cách ghép trong báo cáo dựa trên các lượt được cung cấp trong phạm vi hiện tại. Không dùng nhãn của hồ sơ mở đầu
để suy ra nguồn của mọi cảnh báo gộp. Danh sách sự cố và JSON lưu lý do ghép. Mã lượt thử và tên kịch bản chỉ
hiển thị khi có liên kết. Trường `runner_decision` cho biết trình thử đã tham gia quyết định.

Điểm đề xuất cần liên kết mô phỏng hợp lệ ngoài các điều kiện chấm đã nêu. Không chấm theo trùng thời gian đơn thuần.
Kết luận lành tính, báo sai hay đe dọa cần kết luận rõ ràng trong hồ sơ đã đóng với người duyệt qua Slack hoặc CLI,
không phải mô phỏng hay chạy thử. Chỉ chọn bỏ qua không đủ để xác nhận lành tính. Phản hồi vận hành chỉ tính kết luận rõ ràng.
Khi thiếu quyết định `restore_tp` hoặc `restore_fp`, Lambda dừng trước khi thay đổi tài nguyên.

Mục **Luồng xử lý** trong tab **Vận hành** minh họa các nhánh và đếm từng mã sự cố một lần tại mỗi bước có nhật ký.
Các số đếm không phải phép thử sức khỏe dịch vụ hay bằng chứng độc lập về hiệu quả ngăn chặn.

### Cách đọc sai số đề xuất

Trong `decision_quality`, `input_cases` gồm các hồ sơ đầu vào. Mỗi hồ sơ bị loại được đếm theo lý do đầu tiên trong `excluded`. Các hồ sơ còn lại nằm trong `cases`. Trường `rates` công bố tử số, mẫu số và tỷ lệ, giữ `null` khi mẫu số bằng 0.

| Chỉ số | Tử số | Mẫu số |
| --- | --- | --- |
| `unscored` | Chưa đủ căn cứ chấm | Hồ sơ trong `cases` |
| `unnecessary_containment` | Đề xuất tác động | Đã chấm, kỳ vọng `none` |
| `missed_containment` | Đề xuất `none` | Đã chấm, kỳ vọng tác động |
| `wrong_action_or_target` | Có đề xuất tác động nhưng sai loại hoặc sai đích | Đã chấm, kỳ vọng tác động |

Các chỉ số chỉ xét đề xuất đã thông báo. Chúng không đo sự cố bị SIEM bỏ sót hay số lần cô lập thực tế. `case_to_notification_s` đo thời gian từ lúc tạo case đến thông báo trong nhóm đối chiếu, bao gồm các bước trung gian. Bỏ qua cặp thời gian thiếu hoặc đảo ngược.

### Đối chiếu theo nguồn ở thời điểm thông báo

Chạy `python -m evaluation.validation --out reports/validation.json` với tên tệp mới. Đọc `notification_context.by_source`. Mỗi nguồn có số hồ sơ, chất lượng đầu vào kiểm tra bằng mã hiện tại, số đã đối chiếu và lý do loại đầu tiên. Dữ liệu điều tra được lấy từ bản ghi lúc xử lý. Không thay bằng kết quả tra cứu hôm nay.

Chỉ đối chiếu khi có thông báo, đầu vào đủ điều kiện, tính lại được khuyến nghị đúng phiên bản, bản ghi Enrich khớp audit và hành động khả dụng khớp hồ sơ. Mỗi hàng trong `observed` gồm yêu cầu ban đầu, hành động khả dụng, khuyến nghị điều tra và số hồ sơ. `linked_sources` đếm mỗi nguồn khác tối đa một lần trên một hồ sơ. Không suy ra tác động nhân quả hay tỷ lệ quyết định đúng từ các số đếm này.

## Kiểm tra rule shadow và liên kết nguồn ngày 22/12/2026

[Báo cáo từng rule](../lab/shadow-review.json) đối chiếu 17 rule Wazuh và 3 rule Suricata với phiên bản công bố trên S3. 12 rule chỉ thông báo, 8 rule có cấu hình phản ứng. Cả 20 giữ nguyên shadow. Rule 100110 vẫn active.

Trong 146 lượt chạy có 3 lượt qua bước kiểm tra kế hoạch và dữ liệu đầu vào. Cả ba lặp lại cùng một tình huống tạo tài khoản dịch vụ hợp lệ. Theo kỳ vọng khai báo trước, 100100 và 100102 đều phát cảnh báo ngoài mong đợi ở 3/3 lượt. 100112 được kỳ vọng phát cảnh báo nên không tính là cảnh báo sai. Log thiếu mã phiên bản đang chạy. Không thể suy rộng 3/3 cho môi trường thực hay bản phát hành hiện tại.

- Mỗi lượt chỉ tính một lần cho mỗi rule. Mẫu số chỉ gồm lượt có kỳ vọng bắt buộc tương ứng. Khi thiếu mẫu, tỷ lệ là `null`.
- `published_rates` yêu cầu mã phiên bản Wazuh đầy đủ khớp với bản công bố, kể cả khi đánh giá lượt im lặng. Các quan sát thiếu căn cứ nằm trong `unverified`. ID ánh xạ Wazuh chưa xác nhận SID và bộ chữ ký Suricata thực sự nạp.
- `manual_notification_review` chỉ đưa vào danh sách xem xét khi có phát hiện đúng và đối chứng lành tính cùng bản, chưa thấy kích hoạt sai và không có hành động phản ứng. Đây là điều kiện tối thiểu để xem xét. Người duyệt vẫn cần đánh giá số lượt, tính đa dạng và tác động. Báo cáo không thay đổi lifecycle hoặc chặn lệnh promote thủ công. `rulesctl tune` chỉ đếm nhãn của người duyệt, không đề xuất bật hoặc tắt rule.
- Trong 30 hồ sơ, 24 thiếu định danh tài nguyên, 5 là mẫu. Hồ sơ Wazuh còn lại có bằng chứng S3 và đường đi Enrich → NotifyApproval. Phân tích hồi cứu thấy một StartInstances cùng tài nguyên trong cửa sổ quan sát. Không có cảnh báo liên nguồn đủ điều kiện. Chưa xác định quan hệ nhân quả hay người thao tác trên hệ điều hành.

[Bài thử AWS](../lab/context-aws.json) dùng [kế hoạch đã chốt](../lab/context-trial.json). Phân tích ba nguồn chạy cục bộ với dữ liệu tổng hợp. AWS TestState đọc định nghĩa đang triển khai, nhận kết quả Enrich từ bài thử và phản hồi duyệt mô phỏng. Trường Payload được truyền dạng đối tượng đã giải mã nên tắt kiểm tra kiểu blob của mock Enrich và so sánh toàn bộ kết quả sau ResultSelector. Kiểm tra kết thúc trước các bước ghi trạng thái. Chưa kiểm chứng đồng thời ba cảm biến thật, Lambda thật và thông báo thật.

Chạy lại với quyền đọc AWS và TestState tại us-east-1, dùng đường dẫn đầu ra mới cho mỗi lần đo.

```powershell
$env:AWS_DEFAULT_REGION = "us-east-1"
$env:PYTHONPATH = "src/lambdas;."
$dir = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
python -m evaluation.monitoring.review --out "$dir/review.json"
$env:CONTEXT_TRIAL_REPORT = "$dir/trial.json"
python -m pytest tests/unit/test_context_workflow.py
if ($LASTEXITCODE -ne 0) { throw "Local trial failed" }
$env:DEPLOYED_CONTEXT_INPUT = $env:CONTEXT_TRIAL_REPORT
$env:DEPLOYED_CONTEXT_REPORT = "$dir/aws.json"
python -m pytest tests/contract/test_deployed_context.py
```
