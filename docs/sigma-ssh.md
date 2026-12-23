# Kiểm tra liên kết theo thời gian và phạm vi quy tắc

## Kết luận sử dụng

Giữ Wazuh trong luồng trực tuyến. Dùng pySigma và SQLite ngoại tuyến để kiểm tra nhóm sự kiện theo thời gian. Phép thử chỉ dùng một nguồn SSH, chưa kiểm tra liên kết giữa GuardDuty, CloudTrail và Wazuh. Không đổi trạng thái quy tắc, không chuyển cảnh báo và không kích hoạt phản ứng.

## Phát lại dữ liệu ngoài dự án

Sau khi cài requirements-dev.txt, dùng tệp đích chưa tồn tại.

```sh
python -m evaluation.sigma_ssh --out reports/ssh-new.json
```

Có thể truyền `--input` với CSV đã tải. [Kế hoạch](../lab/sigma-ssh-plan.json) ghim phiên bản và SHA-256 của [OpenSSH Loghub](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/OpenSSH). CI tải lại CSV và đối chiếu kết quả tổng hợp. Không đưa log thô vào Git.

Bộ thử tự xây dựng hai truy vấn Sigma event_count giới hạn ở thông báo sai mật khẩu. Ngưỡng 8 trong 120 giây và yêu cầu cùng IP lấy từ [Wazuh 4.14.8](https://github.com/wazuh/wazuh/blob/v4.14.8/ruleset/rules/0095-sshd_rules.xml). Tên máy được dùng để tách nguồn. Không mô phỏng toàn bộ bộ giải mã, các phương thức xác thực khác, thời gian nhận log hay khoảng bỏ qua 60 giây của Wazuh. Không phải quy tắc do SigmaHQ phát hành.

Trong 2.000 dòng của một ngày, 648 dòng có đủ trường để đưa vào SQLite. 1.352 dòng không phù hợp với cách tách dữ liệu được thống kê riêng. Cả 518 dòng E9 và E10 cùng một dòng E1 được đưa vào. Nhãn mẫu chỉ dùng để đối chiếu sau truy vấn. Hai phía dùng chung phần tách thời gian, máy và IP nên phép so sánh không xác minh độc lập các trường này.

| Nhãn | Dòng | Cửa sổ đối chiếu | Sigma | Dòng riêng trong cửa sổ |
| --- | ---: | ---: | ---: | ---: |
| E9 | 383 | 327 | 327 | 349 |
| E10 | 135 | 61 | 61 | 106 |

[Lần đầu](../lab/sigma-ssh-first-run.json) có cùng số cửa sổ nhưng sai khóa máy ở cả hai nhóm vì backend chuyển chữ thường. Bản sửa mã hóa tên máy bằng hex trước khi nhóm và giải mã khi so sánh. [Lần chạy sau](../lab/sigma-ssh-result.json) khớp cả máy, IP, thời điểm kết thúc và tập LineId. Các cửa sổ chồng lấn. Dòng E1 đăng nhập thành công không tham gia cửa sổ nào. Không có nhãn về quyền truy cập hoặc ý định, không tính tỷ lệ phát hiện tấn công hay báo nhầm. Đây là cùng tập dữ liệu sau khi sửa lỗi.

## Wazuh và audit

Trên Manager sạch, đối chiếu từng mẫu dương với quy tắc cha chính thức, lần ngược qua cả quy tắc cục bộ trung gian. Với mẫu âm, `PARENT_ONLY` là trường hợp cha khớp nhưng dự án kỳ vọng quy tắc con không khớp. `NO_PARENT_MATCH` chỉ cho biết không quan sát được cha tương ứng. Sau khi cài XML, chạy lại toàn bộ mẫu để kiểm tra kết quả ở quy tắc con. Mẫu tạo tài khoản dịch vụ hợp lệ của lab là đối chứng hồi quy đã biết, tách khỏi bộ dữ liệu bên ngoài.

[Phân bố 80792](../lab/audit-profile.json) khớp [lần đo trước](../lab/intake-observation.json) về ngày có tệp, số ID và SHA-256 dòng cuối. Đây là kiểm tra một phần. Trong 15.898 ID duy nhất có 112 tên lệnh. Ba tên phổ biến nhất xuất hiện 6.067, 3.045 và 2.742 lần. Cấu hình [auditd](../infra/hosts/agent/siemsoar.rules) ghi execve với EUID 0 nên có thể thu cả tác vụ quản trị và nền. Chưa xác minh nguyên nhân từng lần thực thi. Giữ toàn bộ log để các quy tắc con 100143 và 100144 tiếp tục phân tích. Không xuất tên lệnh, tham số hoặc định danh máy khỏi Manager trong báo cáo này.
