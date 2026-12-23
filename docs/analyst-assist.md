# Điều tra có dẫn nguồn

[Verified context and detection routing](verified-context.md)

[Field observations and citation comparison](field-brief.md)

Lab triển khai `RESPONSE_MODE=assist_only`. Thiếu cấu hình hoặc giá trị lạ cũng dẫn tới chế độ hỗ trợ.
Đây là cấu hình xử lý cảnh báo thật, riêng biệt với `DRY_RUN`. Phần phát hiện vẫn giữ yêu cầu gốc
trong `origin.requested_plan` và `analysis_candidate` để kiểm toán. Kế hoạch thực tế là `none`
từ lúc tạo hồ sơ. Trường `decision_trace.rule_review` chỉ đánh giá điều kiện metadata.
Kể cả khi đủ điều kiện, SOAR không chọn biện pháp cô lập. Người trực có thể ghi nhận hoặc
đánh dấu báo nhầm khi có căn cứ. Các bước khôi phục cũ được giữ nguyên.

Terraform giới hạn quyền thay đổi tài nguyên của Lambda contain và từ chối hai thao tác trực tiếp
của Step Functions trên EC2 và IAM. Cấu hình thực thi có phê duyệt được giữ cho kiểm thử hồi quy
trong moto. Đổi chế độ cần xem xét lại cả quyền IAM và quy trình phê duyệt. Không dùng báo cáo
có trường analyst hoặc model_selection để phê duyệt.

## Điều tra từ hai hồ sơ được chọn

```powershell
python -m tools.soarctl investigate $focus --include-case $other --reason $reason --verify-bucket $bucket --max-gap-seconds $window --brief --out reports/brief.json
```

Chọn khoảng giây theo tình huống cần điều tra. Chỉ xét liên kết trực tiếp từ sự kiện mở đầu
tới từng bản ghi trong cùng nhóm tài nguyên. Mốc biên được tính. Không suy ra liên kết bắc cầu.

1. Đọc lại phiên bản S3, đối chiếu SHA-256 và dựng lại trường định danh theo nguồn.
2. Đọc lại bằng chứng qua luồng kiểm tra hồ sơ, đối chiếu sự kiện mở đầu, các bản ghi gộp,
   chính sách, nhật ký và thông tin tài sản nếu có. Hai lượt kiểm tra vẫn dùng chung bộ
   chuẩn hóa. Kết quả khớp không chứng minh cảm biến hoặc người cung cấp dữ liệu đáng tin.
3. `analyst.timeline` dẫn tới dữ liệu trong group và identity_context bằng JSON Pointer.
   `analyst.links` trỏ đến hai chỉ số trong timeline, đánh số từ 0. Cùng tài nguyên,
   cùng địa chỉ đối tác và trùng bộ máy, agent, UID đăng nhập, mã phiên là các quan sát riêng.
   Mã phiên có thể tái sử dụng sau khởi động. Không suy ra cùng người, quan hệ nhân quả hay ác ý.
4. Hồ sơ mẫu, chạy thử, thiếu phiên bản, dữ liệu mâu thuẫn hoặc thiếu xác minh không tạo liên kết.
   Một hồ sơ có thể đủ dữ liệu đối chiếu nhưng không có liên kết. Quyền thực hiện hoạt động
   và nhu cầu cô lập vẫn chưa xác định. Mã thoát 2 báo kết quả chưa đủ khi yêu cầu kiểm chứng.

## AI tùy chọn

Thêm `--bedrock` vào lệnh trên để gọi [Converse](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html)
bằng quyền của người chạy CLI. Dùng tệp đầu ra mới. Lệnh có thể tính phí. Mặc định không gọi.
Amazon Nova Micro tại us-east-1 chỉ nhận số thứ tự, cặp tên nguồn, loại liên kết và thứ tự thời gian.
Không gửi nội dung log, mã sự cố, thông tin tài khoản, IP, mã băm hay lý do do người dùng nhập.
Chỉ gửi từ 1 đến 24 liên kết đã đối chiếu. Không gửi một phần khi vượt giới hạn.

Mô hình chọn tối đa ba liên kết để người trực xem trước hoặc trả danh sách rỗng. Mọi văn bản tự do,
chỉ số ngoài phạm vi, trùng lặp hoặc phản hồi bị cắt đều bị từ chối. Kết quả lưu con trỏ về bằng chứng,
mã mô hình, băm đầu vào và mức dùng token. Phép kiểm tra không chấm chất lượng ưu tiên của AI.
Mô hình không có công cụ thực thi. Nếu API lỗi, báo cáo điều tra vẫn đọc được.

## Thực nghiệm

Chạy `python -m evaluation.analyst_trials` để đối chiếu [bộ tình huống](../lab/analyst-trials.json)
được ghi trước ở commit 8bfe93c với mã liên kết và bộ kiểm tra tham chiếu. Xem
[kết quả và lần thử API](../lab/analyst-results.json). TP, FP, FN đếm nhãn liên kết tổng hợp.
Không sử dụng những số này để ước tính độ chính xác phát hiện hoặc phê duyệt trên dữ liệu thật.
Để đánh giá thực địa cần người độc lập gắn nhãn trước, dữ liệu mới và đối chiếu cả ca không liên quan.
