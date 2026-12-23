# Kiểm tra quy tắc và tự tìm ngữ cảnh

## Đường đi của cảnh báo

```powershell
python -m evaluation.monitoring.routing --out reports/routing-new.json
```

Chạy từ gốc dự án, trong môi trường phát triển của dự án. Chọn tệp đầu ra mới.
Lệnh đọc manifest của bản phát hành trên S3, kiểm tra độ dài và SHA-256 của XML Wazuh và
tệp chữ ký Suricata do dự án quản lý. Đối chiếu ánh xạ SID, quy tắc cha Wazuh, nhãn phiên bản,
nhóm phản ứng, kỹ thuật và trạng thái với bộ lọc trong kho mã. Kiểm tra tiếp nguồn, loại sự kiện,
trạng thái và đích Lambda của hai quy tắc EventBridge. Dữ liệu cùng kho S3 chỉ cho thấy tính nhất quán.

Thêm `--hosts` trong phiên lab đang chạy có hẹn giờ để đọc cấu hình thực qua SSM.
Lệnh không bật máy, không gửi sự kiện và không thay đổi quy tắc. Đối chiếu tệp trên máy và
thống kê engine chưa xác minh được từng quy tắc trong bộ nhớ. `runtime_loaded` vì thế giữ
`unverified`. Nếu `issues` có mục, lệnh trả mã 2. Khi tệp không khớp manifest, dừng trước khi phân tích.

[Lượt đo](../lab/routing-check.json) có 21 quy tắc quản lý. Chỉ Wazuh 100110 đủ điều kiện
theo nhóm chuyển tiếp. Quy tắc này do dự án viết, kế thừa Wazuh 5902. Ba SID Suricata
được ánh xạ ở chế độ shadow. GuardDuty có tuyến EventBridge riêng. Số quy tắc có cả ví dụ
khớp và không khớp đo độ bao phủ khai báo kiểm thử tại bản mã đang dùng. Không suy ra tỷ lệ
phát hiện thực tế, phạm vi toàn bộ ATT&CK hay độ chính xác từ con số này.

## Điều tra chỉ đọc

```powershell
python -m tools.soarctl investigate $focus --auto-context --brief --verify-bucket $bucket --max-gap-seconds 3600 --out reports/context-new.json
```

Chế độ này chạy khi người trực gọi CLI. Không dùng cùng `--include-case`, `--reason`
hay tra cứu IP bên ngoài. Việc tra cứu tự động tại thời điểm thông báo vẫn do Lambda Enrich đảm nhiệm.
CLI truy vấn lại chỉ mục hiện tại theo tài nguyên và thời gian tạo, bao gồm tối đa một trang
theo `triage.toml`. Chỉ chọn sự kiện trong khoảng thời gian được yêu cầu, tối đa 60 phút theo
chính sách hiện hành, tới thời điểm sự kiện mở đầu. Hồ sơ phải được tạo chậm nhất vào lúc tạo
hồ sơ đang xem. Đọc lại từng hồ sơ, nhật ký và phiên bản bằng chứng S3 trước khi ghép.

- `context_search` ghi cửa sổ, số hồ sơ được chọn và các lý do loại trừ. `read` chỉ mô tả kết quả
  đọc chỉ mục. Số 0 không chứng minh không có hoạt động. Dữ liệu có thể đến trễ.
- `partial`, `not_queried` hoặc `unavailable` trả mã 2. Không gọi Bedrock trong các trạng thái đó.
  Mặc định không gọi AI. Chỉ dùng `--bedrock` khi cần so sánh có tính phí.
- `analyst.links` chỉ gồm các liên kết cùng lúc hoặc trước mốc mở đầu. Các sự kiện gộp muộn hơn
  trong khoảng so sánh nằm riêng ở `analyst.later_links`. Không dùng chúng để ưu tiên bằng chứng
  trước sự kiện. Trình tự phản ánh thời gian sự kiện, không khẳng định dữ liệu đã có khi thông báo.
- Trạng thái người trực đánh dấu báo nhầm không phải nhãn chân lý độc lập. Báo cáo không cấp quyền
  phản ứng. Lưu đầu ra cục bộ vì có thể chứa định danh và thông tin vận hành.

[Hồ sơ lịch sử](../lab/context-historical.json) là lượt đối chiếu lại hồ sơ EXPIRED ngày 18/12.
Năm bản ghi khớp phiên bản S3. Không có hồ sơ trước đó đủ điều kiện và có bốn liên kết muộn.
Hai kênh đã chấp nhận thông báo, chưa chứng minh người nhận đã đọc. Manifest cũ không có
ánh xạ đầy đủ. Không quy kết kết quả cho bản phát hành hiện tại.

[Tiêu chí thử](../lab/context-protocol.json) được lưu tại commit ea89ac8. Chạy
`python -m pytest tests/unit/test_auto_context.py tests/unit/test_routing.py` để kiểm tra
đường đi qua workflow mô phỏng, tình huống thiếu dữ liệu và sai lệch quy tắc.
