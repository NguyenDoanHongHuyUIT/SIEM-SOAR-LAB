# Rà soát phần tự viết và công cụ có sẵn

Mốc so sánh là commit `637a25e`. Phạm vi gồm phát hiện, tiếp nhận, phân tích, duyệt và phản ứng. Không thay đổi cấu hình chuyển tiếp hay quyền phản ứng.

| Thành phần | Phần do dự án viết | Quyết định |
| --- | --- | --- |
| Wazuh, Suricata, GuardDuty | Quy tắc cục bộ, ánh xạ EVE, lọc sự kiện và chuẩn hóa | Giữ engine gốc, kiểm tra riêng các lớp ánh xạ |
| VirusTotal, AbuseIPDB | Chọn IP đủ điều kiện và tra cứu theo yêu cầu | Giữ tùy chọn, không dùng số báo cáo làm nhãn sự cố |
| EventBridge, Lambda, DynamoDB | Xác định tài nguyên, nhận diện lần gửi lại, khóa case, liên kết bằng chứng | Giữ vì phụ thuộc dữ liệu triển khai. Khóa case không chứng minh các sự kiện có cùng nguyên nhân |
| DynamoDB, CloudTrail | Truy vấn theo thực thể, thời gian, kiểm tra nguồn và nhóm theo IP | Giữ dòng gốc và số đếm. Bỏ suy luận ưu tiên điều tra dựa trên việc xuất hiện thêm nguồn, IP trùng hoặc có hoạt động |
| Chính sách và playbook | Chọn ứng viên phản ứng từ cấu hình, đối chiếu bằng chứng và ghi nhận phê duyệt | Giữ quy tắc vận hành được ghi nguồn. Kiểm tra cú pháp và phiên bản không xác nhận tính cần thiết |
| Step Functions, SDK AWS | Điều phối, chặn thực thi, khôi phục | Giữ workflow hiện có. Chưa có dữ liệu chứng minh chuyển sang Shuffle hay OPA cải thiện quyết định |
| S3 và bộ đánh giá | Mã băm, kiểm tra lại bản ghi, đối chứng | Giữ. Phát lại thành công chỉ xác nhận tính nhất quán với dữ liệu đã ghi |

## Đối chiếu quy tắc

So [XML dự án](../rules/wazuh/siemsoar_host.xml) với [danh mục Wazuh 4.14.8](../rules/reference/wazuh-4.14.8.json). Không trùng ID trong 4.512 mục tham chiếu. Đối chiếu ID chưa loại trừ khả năng hai điều kiện có cùng tác dụng.

| ID dự án | Điều kiện được dùng lại hoặc bổ sung |
| --- | --- |
| 100110, 100120, 100121 | Dùng trực tiếp 5902, 5763, 5712. Giữ lớp gắn nhóm và phiên bản để luồng nhận diện được bản phát hành. Không tính thành ba phát hiện độc lập |
| 100100, 100102–100104, 100140–100142, 100101 | Lọc đường dẫn trên sự kiện FIM 550 hoặc 554, gồm thư mục riêng của lab |
| 100112, 100146 | Lọc tiếp theo shell hoặc tiến trình. Không mặc định hoạt động được lọc là hợp lệ |
| 100143–100145, 100147–100148 | Đặt điều kiện riêng trên bản ghi audit 80792, 80784, 80705 hoặc 80711. Chưa chứng minh không chồng lấn với mọi quy tắc khác |
| Suricata | Ba chữ ký ET Open được quản lý, không có chữ ký mạng tự viết. XML nhận EVE là lớp ánh xạ |

CI chạy `python -m tools.wazuh_logtest --stock --wait 240` trên Manager sạch, sau đó cài XML và chạy toàn bộ bộ thử. Cùng 13 mẫu log được dùng cho ba lớp trực tiếp. `OVERLAP` chỉ được chấp nhận khi chính mẫu âm của quy tắc dự án là mẫu dương của quy tắc con với cùng log, định dạng và vị trí. CI cũng dùng `--container wazuh` để đối chiếu 53 mẫu của 15 quy tắc còn lại, gồm FIM và audit, với các quy tắc cha chính thức.

## Lựa chọn cơ chế liên kết

[Quy tắc SSH của Wazuh](https://github.com/wazuh/wazuh/blob/v4.14.8/ruleset/rules/0095-sshd_rules.xml) đã xử lý chuỗi sự kiện tại Manager. Không lặp lại phép đếm đó bằng Python. Trong kiến trúc hiện tại GuardDuty đi qua EventBridge và CloudTrail được tra cứu theo yêu cầu. Manager không có đủ đầu vào để thay thế truy vấn xuyên nguồn này.

[Đặc tả Sigma Correlation](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html) hỗ trợ nhóm theo trường và bí danh. Cần kiểm tra backend thực thi, ánh xạ thực thể, thứ tự thời gian, dữ liệu thiếu và khả năng truy ngược từng dòng trước khi dùng thay phần truy vấn. Đã [chạy thử Sigma Correlation trên SQLite ngoại tuyến](sigma-ssh.md). Chưa đánh giá trên backend trực tuyến của lab. Không thêm engine chỉ để xử lý số đếm mô tả.

## Kiểm chứng thay đổi

[Kế hoạch](../lab/context-pairs-plan-v2.json) · [So sánh theo cặp](../lab/context-comparison-v2.json) · [Kết quả workflow mô phỏng](../lab/context-result-v2.json)

Ba nguồn × bốn trạng thái truy vấn trên cùng đầu vào mô phỏng. Chạy Enrich với hai phiên bản triage trên các bản sao của cùng bản ghi trước xử lý. So sánh cả lịch sử, CloudTrail, khoảng thời gian, lịch sử tuần trước và đầu ra Enrich gồm đích phản ứng. Cả 12 cặp bằng nhau ở các trường này. Bốn gợi ý trùng IP được thay bằng hai `review_only` và hai `verify_sources`. Tám trường hợp khác giữ nguyên.

Bài thử mô phỏng cả nhánh có quyền đề xuất cô lập để kiểm tra quyết định không bị thay đổi khi mất nguồn. Không thực thi cô lập. Không suy ra tỷ lệ báo nhầm, độ bao phủ hoặc lợi ích trên dữ liệu thực từ các mẫu này.
