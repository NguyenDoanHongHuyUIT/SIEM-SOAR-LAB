# Kiểm chứng từ cảnh báo đến vụ việc

## Phiếu thực nghiệm của sinh viên

Sao chép phần này vào nhật ký riêng. Điền bảng đầu trước khi chạy, lưu phiên bản và thời gian. Nếu đổi giả thuyết, mở một lượt mới. Giữ cả kết quả không như dự kiến.

| Trước thực nghiệm | Sinh viên ghi |
|---|---|
| Câu hỏi cần trả lời và giả thuyết có thể bị bác bỏ | |
| Nguồn log và trường dữ liệu làm căn cứ | |
| Tình huống cần phát hiện và đối chứng lành tính tương ứng | |
| Mục tiêu lab, phiên bản mã, bản phát hành rule | |
| Từng nguồn, rule ID, có cần mở vụ việc hay chỉ quan sát | |
| Cặp nguồn dự kiến, khoảng cách thời gian và lý do chọn | |
| Số lần lặp, thời gian chờ, điều kiện loại một lượt | |
| Thời điểm chốt và đường dẫn bản kế hoạch | |

Runner lưu bản kỳ vọng riêng trước lúc thực thi. Phiếu trên bổ sung giả thuyết và lựa chọn phương pháp. Công cụ không kiểm tra được sinh viên đã chốt khoảng cách thời gian trước khi xem log hay chưa. Không nhập bổ sung kỳ vọng vào lượt cũ.

| Sau thực nghiệm | Sinh viên ghi |
|---|---|
| Run ID, case ID, phiên bản và mã băm bằng chứng | |
| Dòng log gốc đã che thông tin nhạy cảm, trường và giờ nguồn | |
| SIEM có ghi nhận rule không, SOAR có mở vụ việc không | |
| Có bằng chứng liên kết trực tiếp không, trường nào trùng hay khác | |
| Kết quả đối chứng, số lượt đủ điều kiện và số lượt bị loại | |
| Điểm trái kỳ vọng, giả thuyết thay thế và cách kiểm tra tiếp | |
| Giới hạn kết luận và phần công việc tự thực hiện | |

Một câu hỏi có thể chọn là liệu một lần SIEM ghi nhận rule có luôn tương ứng với một vụ việc mới. Dùng log và lịch sử gộp cảnh báo để giải thích một trường hợp cụ thể. Không kết luận lỗi ở bộ chuyển tiếp chỉ từ việc thiếu vụ việc.

## Tạo báo cáo

Từ thư mục gốc, dùng tài khoản có quyền đọc bảng. Mỗi lệnh xuất ra tệp mới. Chỉ lệnh thứ hai đọc thêm phiên bản bằng chứng S3 khi có cặp cần kiểm tra. Đặt `$gapSeconds` theo kế hoạch đã chốt.

```powershell
python -m evaluation.validation --out reports/trials.json
python -m evaluation.validation --verify-bucket $env:EVIDENCE_BUCKET --max-gap-seconds $gapSeconds --out reports/pairs.json
Get-FileHash reports/pairs.json -Algorithm SHA256
```

Có thể chạy ngoại tuyến bằng `python -m evaluation.validation --offline cases.json runs.json`. Hai tệp là danh sách bản ghi, gồm lịch sử audit trong case và bản kỳ vọng riêng trong `predeclared`. Bản ngoại tuyến không xác thực nguồn dữ liệu và không đọc S3.

## Đọc kết quả

- `excluded` ghi lý do đầu tiên loại từng lượt. Cần bản kỳ vọng khớp, thời gian hợp lệ, mục tiêu và danh sách vụ việc quan sát được. Dữ liệu mẫu, canary, thử độ bền, xung đột, gộp vào vụ việc cũ hoặc thiếu hồ sơ được tách khỏi phép đo mở vụ việc. Đối chiếu bằng mục tiêu và khung giờ có thể nhầm khi có hoạt động nền.
- `trials` đếm mỗi tổ hợp lượt, nguồn và rule một lần. Với lượt cần phát hiện, `tp` và `fn` chỉ xét kỳ vọng bắt buộc mở vụ việc. Recall bằng TP chia cho tổng TP và FN. Rule tùy chọn, shadow và cảnh báo ngoài kế hoạch có nhãn riêng. `siem_rule_seen` chỉ đối chiếu ID trong danh sách SIEM. Danh sách này không có định danh nguồn độc lập. Giá trị null biểu thị thiếu căn cứ.
- `benign.fraction` là tỷ lệ lượt lành tính có ít nhất một vụ việc gắn nhãn FP. Vi phạm shadow được báo riêng. Không có lượt đối chứng thì tỷ lệ là null. Xem thêm [đánh giá tầng SIEM và rule](evaluation.md).
- `co_observation` xét từng cặp nguồn có kỳ vọng bắt buộc trong cùng lượt. Mỗi bên cần ít nhất một TP. `not_both_observed` là thiếu ít nhất một bên. `not_requested` là chưa yêu cầu đọc S3. `linked` cần ít nhất một cặp cảnh báo mở vụ việc qua [đối chiếu trực tiếp](investigation.md). `incomplete_evidence` là chưa đủ bằng chứng để kết luận. `no_direct_link` là đã xác minh các bản ghi nhưng không có cặp phù hợp. Liên kết không xác nhận cùng thủ phạm.
- `event_to_case` đo riêng trên lịch sử vụ việc, kể cả các lượt chưa có kỳ vọng. Lấy `created_at` trừ `event_time`, chỉ xét cảnh báo mở vụ việc, loại mẫu đã đánh dấu, trạng thái mẫu chưa rõ, canary theo metadata hiện tại, xung đột và thời gian âm hoặc không hợp lệ. Con số bao gồm độ trễ phía nguồn và sai lệch đồng hồ. Không dùng nó để xếp hạng tốc độ các công cụ hay đo riêng thời gian xử lý Lambda.

Khi bảo vệ, trình bày một đường đi từ log gốc đến quyết định, một trường hợp bị loại và một kết luận có giới hạn. Nêu rõ phần đã dùng công cụ hỗ trợ theo quy định của trường.

## Quy trình kiểm chứng trước khi báo cáo

Tạo thư mục `reports` trên máy. Các tệp chứa lịch sử, lý do đánh giá và bằng chứng chỉ lưu cục bộ. Mỗi lần chạy chọn tên tệp mới. Đặt vùng, tên bảng và bucket theo môi trường lab. Lệnh không có `--live` của `readiness` chỉ đọc danh mục trong repo.

```powershell
python -m evaluation.iam_review --region us-east-1 --target-count 2
python -m evaluation.readiness --live --verify-bucket $env:EVIDENCE_BUCKET --out reports/readiness.json
python -m pytest tests/unit/test_workflow.py tests/unit/test_playbooks.py tests/unit/test_pipeline.py tests/unit/test_investigation.py tests/unit/test_decision_evidence.py --junitxml=reports/checks.xml
python -m evaluation.load_test --out reports/local-load.jsonl
python -m evaluation.experiment --out reports/options.json catalog
```

### Phạm vi số đo

1. `integrity` phân biệt đối chiếu tiêu đề, thời gian, mã băm phiên bản và định danh. Bản ghi lịch sử thiếu thông tin giữ nguyên trạng thái chưa đủ căn cứ. Dùng thêm `soarctl audit-checkpoint` và `audit-verify` để kiểm tra thay đổi bảng audit. Lưu mã băm ở nơi độc lập với tệp.
2. `coverage` chỉ xét metadata rule dự án và phiên bản ATT&CK đã ghim. `configured` có rule active hoặc enforce, `partial` có ánh xạ chưa hoạt động hoặc có lần bỏ sót, `unsupported` chưa có ánh xạ trong tập này. `unknown_mappings` tách rule chưa xác định. `verified` yêu cầu một kỹ thuật chính xác, lượt hợp lệ với kỳ vọng bắt buộc, SIEM thấy ID, vụ việc có bằng chứng phiên bản, mã phát hành khớp tiền tố trong cảnh báo và không chạy thử. Một lần đạt không đo được khả năng phát hiện mọi biến thể. `native` đối chiếu riêng loại GuardDuty với CTID. Chỉ `verified_hits` có dữ liệu thử nghiệm đạt điều kiện. Không cộng hai danh mục thành một tỷ lệ. `decisions` kiểm tra bản ghi playbook, còn JUnit ghi từng bài thử mô phỏng.
3. `load_test` chạy các mức 10, 100, 500, 1.000, 5.000 trên Moto, tối đa 3 tiến trình mặc định. Mỗi bảng độc lập nhận tối đa 20 sự kiện, nửa đầu là ID mới và nửa sau gửi lại. Đo thời gian chuẩn hóa, lưu S3 và giao dịch DynamoDB mô phỏng. Lệnh gọi Step Functions được giả lập tại client. Mỗi lô chỉ có một hồ sơ mới. Kiểm tra đúng một lần gọi, tên, đích, chuỗi JSON đã lưu và ARN đã xác nhận. Xem [đối chiếu hai phiên bản](architecture.md#đối-chiếu-luồng-tiếp-nhận). EPS gồm thời gian chuẩn bị, đọc kiểm và dọn bảng, còn các phân vị chỉ đo vòng xử lý một sự kiện. Không dùng để kết luận tải AWS, cạnh tranh trên một bảng, chi phí hay độ chính xác phát hiện. Xem thêm kiểm thử đọc đồng thời xen kẽ, lỗi chèn audit và phục hồi trong JUnit.
4. `assets` dùng quan sát đã ghi khi xử lý. `timeline` lưu riêng giờ nguồn và giờ audit, giữ bản gốc cùng UTC, tách thời gian thiếu múi giờ. `feedback` nhóm nhận xét theo nguồn, rule và phiên bản khi có verdict rõ, người duyệt và lý do khớp audit. Không tự tắt rule hay đưa vào danh sách bỏ qua.
5. Chọn kịch bản có kỳ vọng cùng đối chứng lành tính trong `options.json`. Điền phiếu trước khi chạy. Ví dụ dưới dùng biến PowerShell do người thực nghiệm đặt theo phiếu. Lưu SHA-256 in ra khi chốt ở nơi độc lập. Chỉ dùng `assess` sau khi kết thúc các lượt thực nghiệm.

```powershell
python -m evaluation.experiment --out reports/plan.json freeze --scenario $positive --scenario $control --hypothesis $hypothesis --repetitions $repetitions --gap-seconds $gapSeconds --rationale $rationale
python -m evaluation.experiment --out reports/assessment.json assess --plan reports/plan.json --sha256 $pinnedDigest --bucket $env:EVIDENCE_BUCKET
```

`freeze` không chạy kịch bản. `assess` kiểm tra mã băm, đối chiếu phiên bản kịch bản cục bộ và chỉ xét các bản kỳ vọng của runner ghi sau mốc chốt. Lượt khác trên cùng tài nguyên vẫn tham gia kiểm tra chồng lấn. Mọi lượt đủ điều kiện cùng kịch bản sau mốc đó đều được tính, kể cả lượt vượt số lượng dự kiến. Khi `counts_match` sai, cần giải thích chênh lệch trước khi kết luận. Dấu thời gian trên máy và tệp băm không phải chứng thực độc lập. Báo cáo chụp tại thời điểm đọc, không tự phê duyệt hay thay đổi hệ thống.

### Thời gian xử lý trong lịch sử

`historical_response` trong báo cáo CLI dùng toàn bộ lịch sử đầu vào, tách khỏi các
lượt thực nghiệm đã chốt. Mỗi hồ sơ phải có đúng một lần ghi nhận cho từng bước
`case_created`, `notified:approval`, `decision:approval:approve` và `status:ISOLATED`
theo thứ tự thời gian. Loại mẫu, canary, hồ sơ không rõ trạng thái mẫu, mốc thiếu,
trùng, sai thứ tự, có dấu hiệu mô phỏng hoặc thiếu xác nhận `dry_run=false` khi cô lập.
Thời gian thông báo tính từ lúc hệ thống ghi nhật ký. Trạng thái ISOLATED phản ánh
nhật ký của workflow. Phép đo này không chứng minh tác động trên tài nguyên hay
tính đúng đắn của quyết định. Khi không có hồ sơ đủ điều kiện, trung vị là null.

### Phiên bản rule khi đọc kết quả

`rules_release` ghi con trỏ S3 tại thời điểm chuẩn bị lượt chạy. `wazuh_release`
tổng hợp nhãn `siemsoar_rev_` trên chính các cảnh báo Wazuh của máy trong cửa sổ đo.
Nhãn này không xác nhận phiên bản engine Suricata. Không suy ra phiên bản đang chạy
chỉ từ S3, kể cả khi máy đã dừng lúc phát hành rule.

| Trạng thái | Căn cứ |
|---|---|
| `match` | Mọi cảnh báo cùng ghi một SHA đầy đủ trùng với con trỏ trên S3 |
| `prefix_only` | Chỉ có tiền tố SHA trùng khớp, chưa kiểm chứng đủ phiên bản |
| `mismatch` | Nhãn quan sát được khác SHA đã công bố |
| `conflict` | Có nhãn mâu thuẫn, sai định dạng hoặc nhiều phiên bản trong cửa sổ |
| `unavailable` | Không có nhãn sử dụng được, kể cả hồ sơ cũ |
| `incomplete` | Nhãn đã thấy khớp nhưng có cảnh báo không ghi nhãn |
| `no_pointer` | Có nhãn nhưng thiếu SHA đầy đủ trên S3 |

Khi phiên bản khác nhau, đối chiếu SHA-256 tệp XML trên manager với từng bản
phát hành, ghi riêng kết quả và giữ nguyên dữ liệu lượt chạy. Không gộp số liệu
theo một phiên bản chỉ dựa trên sự trùng khớp mã rule. Nếu đầu ra SSM có dấu hiệu
bị cắt, lượt chạy bị đánh dấu lỗi quan sát.

Với lượt lành tính, một hoặc nhiều hồ sơ phát sinh chỉ tính một lần trong
`benign.runs_with_fp`. Bao gồm trường hợp rule chỉ quan sát vẫn mở hồ sơ
(`shadow_violation`). Cảnh báo chỉ nằm ở SIEM không được tính là hồ sơ SOAR.

### Kết quả lab AWS ngày 18/12/2026

Đối chiếu lại ngày 21/12/2026 bằng lịch sử DynamoDB và từng phiên bản S3.
Giữ riêng hai phép đo vì chúng trả lời hai câu hỏi khác nhau.

| Phép đo | Kết quả quan sát | Giới hạn |
|---|---|---|
| [Đối chứng tài khoản dịch vụ](../lab/experiment.json) | 3/3 lượt có cảnh báo 100112, 0/3 mở hồ sơ SOAR | Cả ba lượt dùng cùng sensor. Chưa có lượt dương đủ điều kiện theo kế hoạch này. |
| [Kiểm tra gộp](../lab/provisioning-retry-2.json) | 3 mã lần gửi khác nhau của rule 100110, cùng gộp vào hồ sơ đang chờ, 0 hồ sơ mới | Hoạt động quản trị lành tính, chỉ kiểm tra luồng xử lý. Không tính vào độ chính xác phát hiện. |

[Lượt đầu](../lab/provisioning-check.json) và [lần thử lại](../lab/provisioning-retry.json) dừng
ở bước kiểm tra hạn tài khoản. Mỗi lượt đã phát sinh một cảnh báo 100110. Giữ nguyên
hai lỗi thực thi. Lượt thứ ba có ba xác nhận dọn dẹp. Tổng cộng một cảnh báo mở hồ sơ
và bốn cảnh báo gộp. Năm lần gửi có định danh riêng, khớp phiên bản S3, SHA-256
và kết quả tái hiện đề xuất. Thời gian từ mốc Wazuh đến ghi nhận gộp trong lượt
thứ ba lần lượt là 3,394, 1,630 và 1,282 giây.

Hồ sơ mở sau 3,244 giây và ghi nhận thông báo chờ duyệt sau 10,005 giây tính
từ mốc cảnh báo đầu. Đề xuất `ec2_isolate` khớp chính sách nhưng hoạt động được
phép. Hồ sơ hết hạn ở trạng thái `EXPIRED`, không ghi nhận cô lập. Đây là ví dụ
cho thấy khớp chính sách chưa đủ để khẳng định cần ứng phó.

S3 trỏ đến `216658d`, trong khi các cảnh báo 100110 và XML trên manager ghi
`919e22e`. Hai XML trùng nhau sau khi loại riêng nhãn phiên bản. Ba lượt đối chứng
ban đầu không lưu nhãn trong bảng lượt chạy. Khi đọc lại log trên manager, mã
rule và thời gian khớp dữ liệu gốc, nhãn là `919e22e`. Báo cáo từ DynamoDB vẫn
hiện `unavailable` cho ba lượt đó. Với lượt `pipeline_only` có lưu nhãn,
xem `excluded[].wazuh_release` để kiểm tra sai lệch mà không đưa lượt vào mẫu đo.
