# Kiểm tra quyết định xét duyệt

Chạy từ thư mục gốc với môi trường Python của dự án. Lệnh chỉ đọc hồ sơ và nhật ký.
Không đưa báo cáo chứa thông tin vận hành lên GitHub.

```powershell
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
python -m tools.soarctl explain $caseId --verify-bucket $bucket --opa $opa | Out-File reports/review.json -Encoding utf8
```

`$opa` là đường dẫn tới tệp thực thi [Open Policy Agent](https://github.com/open-policy-agent/opa/releases/tag/v1.23.3)
đã kiểm tra SHA-256. Bỏ `--opa` để chỉ chạy Python. Bỏ `--verify-bucket` sẽ bỏ qua kiểm chứng nội dung S3.
Kiểm tra mã thoát của Python và các trường trong JSON trước khi sử dụng báo cáo.

- `rule_review_replay` đối chiếu hồ sơ với đúng một bản ghi enriched, mã băm chính sách và logic review,
  đề xuất ban đầu, tham chiếu bằng chứng, từng điều kiện và hành động cuối. Dùng candidate để tái hiện
  đề xuất bị hạ xuống none. Chỉ đánh giá cổng xét duyệt Wazuh và Suricata.
- `match` cho biết phép tính nhất quán với hồ sơ. Đọc `decision_trace.rule_review.state` để phân biệt
  eligible và blocked. `not_evaluated` là bước đã bỏ qua. `unavailable` là thiếu dấu vết.
  Nếu sai phiên bản, dùng đúng bản mã nguồn đã lưu cho thời điểm đó rồi chạy lại. Không tự tải hoặc chạy mã cũ.
- `opa_binding` chỉ đối chiếu bộ ba nguồn, mã quy tắc và hành động với danh sách
  `wazuh.response.reviewable` từ policy.toml hiện hành sau khi replay khớp. OPA nhận JSON qua stdin,
  không nhận log thô. CI kiểm tra cả hai chiều. OPA không tham gia Lambda, không có quyền duyệt.
  Không chạy được OPA khi đã yêu cầu hoặc kiểm tra sai lệch sẽ trả mã 2.
- `selection_replay` và `evidence_checks` là kết quả kiểm tra riêng khi đọc S3. Hồ sơ và nhật ký
  cùng bị sửa có thể vẫn nhất quán. Không dùng kết quả replay để kết luận tấn công hay sự cần thiết cô lập.

## Tìm kiếm cục bộ bằng AI

Tùy chọn thử nghiệm, chạy riêng trên máy phân tích với Python 3.11.
[Tệp mô hình](https://huggingface.co/intfloat/multilingual-e5-small/tree/614241f622f53c4eeff9890bdc4f31cfecc418b3)
được kiểm tra SHA-256 trước khi nạp. Lệnh dưới tải mô hình một lần vào thư mục tạm, không gửi báo cáo.

```powershell
$dir = Join-Path $env:TEMP "siemsoar-review-136"
python -m venv "$dir/ai"
$py = "$dir/ai/Scripts/python.exe"
& $py -m pip install --only-binary=:all: -r tools/requirements-search.txt
$url = 'https://huggingface.co/intfloat/multilingual-e5-small/resolve/614241f622f53c4eeff9890bdc4f31cfecc418b3'
curl.exe -fsSL "$url/tokenizer.json" -o "$dir/tokenizer.json"
curl.exe -fsSL "$url/onnx/model_qint8_avx512_vnni.onnx" -o "$dir/model_qint8_avx512_vnni.onnx"
& $py -m tools.evidence_search reports/review.json --model-dir $dir --query "Bằng chứng có phiên bản S3 không?"
```

Mô hình chỉ xử lý câu hỏi và 10 mô tả trường do dự án biên soạn. Không đưa bí mật vào câu hỏi.
Ba kết quả đầu kèm JSON Pointer, giá trị boolean lấy trực tiếp từ báo cáo và độ tương đồng cosine.
`null` nghĩa là thiếu giá trị hợp lệ. Đọc kỹ chiều của tên trường, ví dụ `evidence.not_truncated`
bằng true nghĩa là cờ truncated bằng false. Mô hình có thể trả về trường không liên quan khi câu hỏi
nằm ngoài phạm vi. Điểm tương đồng không đo rủi ro, không xác thực dữ liệu và không điều khiển SOAR.
[Ba câu hỏi thử](../lab/search-queries.json) chỉ kiểm tra khả năng truy xuất trường.
