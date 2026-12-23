# Đối chiếu liên kết và bản tóm tắt

Chạy [lệnh điều tra](analyst-assist.md) với `--brief` để xem `evidence_summary`.
Công cụ ưu tiên tối đa ba liên kết có thêm căn cứ về địa chỉ đối tác hoặc bộ định danh Audit,
giữ thứ tự thời gian trong từng nhóm. Đây là cách sắp xếp để đọc, không tính xác suất tấn công.
Mỗi mục có hai sự kiện, đường dẫn tới bản ghi, loại liên kết và chênh lệch thời gian có dấu
tính bằng micro giây so với cảnh báo mở đầu. Danh sách đầy đủ vẫn ở `analyst.links`.

Thêm `--bedrock` sẽ tạo thêm `model_summary` từ các chỉ số mô hình chọn. Khi AI trả danh sách rỗng,
không có bản tóm tắt AI. Người đọc vẫn xem được kết quả cục bộ. Trước khi gửi, CLI tính lại căn cứ
từ các trường đã đối chiếu trong bộ nhớ. Các mã băm đối tác và phiên không nằm trong yêu cầu API.
Bản báo cáo cục bộ có thể chứa mã định danh và cần được bảo vệ như hồ sơ điều tra.

## So sánh có đối chứng

[Kế hoạch](../lab/brief-protocol.json) được lưu ở commit 09f2600 trước khi thử.
[Bốn lượt gọi](../lab/brief-comparison.json) dùng cùng ba loại quan sát tổng hợp, thay đổi vị trí.
Mỗi lượt có sáu liên kết, trong đó ba liên kết thỏa tiêu chí công bố. Cách lấy ba liên kết đầu
thu được 6/12 mục kỳ vọng. Cách lọc theo tiêu chí và Nova Micro đều thu được 12/12.
Mô hình có nhận tiêu chí trong câu lệnh. Kết quả đo khả năng làm theo tiêu chí, không cho biết
AI điều tra tốt hơn con người, giảm bao nhiêu thời gian hoặc phát hiện được bao nhiêu tấn công.

- `python -m evaluation.brief_comparison` chạy hai cách chọn cục bộ.
- `python -m evaluation.brief_comparison --bedrock` gọi API có tính phí cho bốn tình huống giả lập.
- `python -m pytest tests/unit/test_brief_comparison.py` đối chiếu mã băm đầu vào, tính lại kết quả
  từ các tham chiếu đã lưu và kiểm tra trường hợp phải dừng trước API. Không cần gọi AWS.

## Quan sát có kiểm soát trên lab

[Biên bản](../lab/field-https.json) ghi cửa sổ UTC ngày 23/12/2026 dài khoảng 17 giây.
Sensor gửi một yêu cầu HEAD HTTPS đến aws.amazon.com qua sudo dưới tài khoản nobody.
Curl trả HTTP 200, dùng cổng 49387 và xác thực TLS thành công. Wazuh Manager ghi một
cảnh báo sudo khớp lệnh, nằm ngoài nhóm chuyển tiếp. Suricata có một bản ghi TLS trong
phần EVE đọc được nhưng không khớp đủ địa chỉ nguồn của sensor, cổng nguồn, cổng đích 443 và SNI.
Không thấy luồng đối chứng trên cổng 49388. Không xác lập được liên kết giữa hai nguồn.

[Bộ đọc](../evaluation/monitoring/field_probe.py) chỉ đọc tối đa 16 MiB cuối mỗi tệp.
Kết quả có thể chịu ảnh hưởng của giới hạn tệp, thời gian ghi log và đồng hồ giữa các máy.
Số finding GuardDuty theo ID máy và thời điểm cập nhật, cùng số hồ sơ SOAR mới, đều bằng 0
trong cửa sổ tại thời điểm truy vấn. Đây không phải phép đo mất log, cũng không phải kiểm thử
phát hiện tấn công. Không gửi dữ liệu lab cho AI.

## Chẩn đoán khởi động

Đối chiếu nhật ký trên cùng sensor cho thấy sudo chạy lúc 02:52:31 UTC, còn Suricata báo
`Engine started` lúc 02:52:40. Dịch vụ đã báo active trước khi engine sẵn sàng.
[Lượt chẩn đoán](../lab/field-readiness.json) theo [kế hoạch riêng](../lab/field-readiness-plan.json)
chờ hai lần đọc bộ đếm tăng, xác nhận địa chỉ nguồn và kéo dài thời gian quan sát.
Wazuh ghi một cảnh báo sudo, Suricata ghi một luồng TLS khớp và không thấy luồng khớp
trên cổng đối chứng. Cảnh báo nằm ngoài nhóm chuyển tiếp. Không ghi nhận hồ sơ SOAR mới
hoặc finding GuardDuty cập nhật cho sensor trong cửa sổ. Hai lần có thời gian chờ khác nhau
nên không thể quy toàn bộ chênh lệch cho một nguyên nhân.

Khi đồng bộ thành công, `python -m tools.soarctl lab watch` báo `suricata_capture`.
`packets_observed` yêu cầu đúng tiến trình, mốc engine của lần chạy hiện tại và hai mẫu
liên tiếp tăng trong stats.log. Mẫu cuối phải mới trong phạm vi một chu kỳ vừa đo.
Khi chưa đủ dữ liệu, đồng hồ máy ngoài UTC, bộ đếm đứng yên hoặc log cũ, cần kiểm tra
trước khi đo. Đây là thông tin quan sát, không tự chạy thử nghiệm hay xác nhận mọi gói đã được ghi.
