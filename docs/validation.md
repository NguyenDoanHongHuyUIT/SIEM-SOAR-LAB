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
