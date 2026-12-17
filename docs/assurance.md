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

- EC2 dùng `instance_exists`, `protected`, `workload`. IAM dùng `allowed_prefix`, `user_exists`, `key_active`. Chỉ ghi dữ kiện đã quan sát cho đúng tài nguyên. Chế độ ngoại tuyến không tra cứu AWS, không tự ánh xạ tên agent sang EC2 và không xác thực độc lập các dữ kiện cung cấp.
- `requested` là đề xuất đầu vào. `decision` ghi bước kiểm tra phạm vi theo chính sách hiện hành. `complete=false` biểu thị thiếu dữ kiện hoặc yêu cầu không hợp lệ. Chế độ này không gửi thông báo, phê duyệt, thực thi hoặc chấm độ chính xác. Lịch sử thiếu `decision_trace` vẫn để trống.
- `observed_id` chỉ xác nhận trùng SHA-256 của nguồn và mã giao nhận. `ambiguous` là trùng lặp. `not_observed` là chưa thấy mã trong dữ liệu đối chiếu, có thể do thiếu lịch sử hoặc sự kiện chưa đến. `shadow=null` khi không có đầu vào độc lập. Không coi các trạng thái này là bằng chứng tấn công hoặc mất log.

## Mở rộng

Với biến thể mới của cùng engine, thêm metadata có tài liệu nguồn, mẫu kiểm thử dương và âm, rồi kiểm tra bằng công cụ hiện hữu ở trạng thái shadow. Khai báo kỳ vọng trước khi chạy. Không dùng mẫu nhà cung cấp để đo khả năng phát hiện. Chỉ thêm hành động mới khi đã có cách xác minh mục tiêu, thu thập dữ kiện, kiểm tra phạm vi, phê duyệt, kiểm tra lại trước thực thi và khôi phục. Các phần dùng chung nằm ở `schema.py`, `handlers/enrich.py` và `siemsoar/scope.py`. Mỗi engine mới cần bộ chuẩn hóa và cách xác thực nguồn riêng trước khi phân loại.
