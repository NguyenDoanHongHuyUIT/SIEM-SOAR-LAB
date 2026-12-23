# Quan sát cảnh báo đã lưu

Khi Wazuh Manager đang chạy, dùng tên tệp mới cho mỗi lần đo. Lệnh không bật máy.

```sh
python -m evaluation.monitoring.intake --days 7 --out reports/intake-new.json
```

Chọn từ 1 đến 7 ngày lịch UTC, tính từ đầu ngày đầu tiên đến trước thời điểm thu thập. Khi cả hai mã băm quy tắc khớp, `lab watch` ghi `intake_snapshot` cho ngày UTC hiện tại hoặc `intake_unavailable` nếu thu thập lỗi. Các lần đọc trong ngày bao trùm nhau. Không cộng dồn chúng.

## Cách đối chiếu

- Bộ đọc kiểm tra bản phát hành và mã băm XML trên Manager, rồi lọc theo tên agent của sensor và thời gian Wazuh. Chỉ có cảnh báo lưu trong alerts.json hoặc tệp lưu trữ theo ngày. Không đo được sự kiện không đến Manager.
- Cùng ID và cùng byte của dòng JSON sau khi bỏ ký tự xuống dòng được tính một lần. Nếu nội dung mâu thuẫn, loại mọi bản sao của ID đó. Khác ID vẫn tính riêng, kể cả khi cùng một nguyên nhân.
- Với quy tắc quản lý trong dự án, đối chiếu ID, nhóm phiên bản, trạng thái và phản ứng. Suricata cần thêm nhóm suricata và SID tương ứng. `forwarding_group` cho biết nhóm cấu hình, chưa xác nhận SOAR đã nhận. `other_revision` được tách riêng.
- `installed_wazuh_id` chỉ biểu thị ID xuất hiện một lần trong các XML nhà cung cấp đọc được, không trùng quy tắc cục bộ. Chưa xác nhận nguồn gốc nội dung hoặc phiên bản tại thời điểm phát sinh. Nếu có XML cục bộ không đọc được, bỏ phân loại này.
- Kiểm tra `files`, `unparsed_vendor`, `unparsed_local`, `excluded` và `partial` trước khi diễn giải. Giới hạn đọc là 64 MiB đầu mỗi ngày sau giải nén. Báo cáo giữ tối đa 48 nhóm nhiều nhất và tổng từng loại. Nếu cắt nhóm, số lượng không xác định của quy tắc chạy thử là `null`.
- Mỗi nhóm có thời điểm và SHA-256 của dòng gần nhất để đối chiếu ở Manager. Mã băm không chứng minh sự kiện là tấn công. Không gửi log thô, tạo case, tra cứu IP, đổi trạng thái quy tắc hay kích hoạt phản ứng qua bộ đọc này.

## Lần đo ngày 23/12/2026

[Tiêu chí đặt trước](../lab/intake-protocol.json) · [Số liệu tổng hợp](../lab/intake-observation.json)

Có tệp ngày 18, 22 và 23 trong bảy ngày khảo sát. Một XML nhà cung cấp không phân tích được. Trong 16.296 ID riêng biệt, 16.233 khớp danh mục Wazuh đọc được, 39 mang phiên bản khác và 24 khớp quy tắc chạy thử hiện hành. Riêng 80792 xuất hiện 15.898 lần. Giữ số lượng gốc và xem theo nhóm để điều tra.

| ID Wazuh chạy thử | Số ID sự kiện |
| --- | ---: |
| 100100 | 8 |
| 100102 | 8 |
| 100112 | 4 |
| 100145 | 4 |

Các quy tắc chạy thử còn lại, kể cả ET Open, có 0 bản ghi khớp trong phần đã đọc. Chưa có nhãn độc lập và dữ liệu có thể chứa lượt thử của lab. Chưa đủ căn cứ để tính độ chính xác, kết luận bỏ sót hay mở chuyển tiếp.
