# SIEM/SOAR trên AWS

Đồ án chuyên ngành · UIT · Khoa Mạng máy tính và Truyền thông

Nguyễn Đoàn Hồng Huy · 23520628 · NT114.R11

GuardDuty, Wazuh và Suricata cung cấp cảnh báo. SOAR lưu bằng chứng, đề xuất hành động theo chính sách và yêu cầu người vận hành xét duyệt trước khi tác động đến EC2 hoặc IAM.

## Đọc mã theo một cảnh báo

| Bước | Mở tệp |
|---|---|
| 1. Tiếp nhận qua EventBridge | [ingest.py](src/lambdas/handlers/ingest.py) |
| 2. Chuẩn hóa dữ liệu và chọn đề xuất | [schema.py](src/lambdas/siemsoar/detection/schema.py) · [policy.toml](src/lambdas/siemsoar/decision/policy.toml) |
| 3. Lưu bằng chứng, gộp cảnh báo trùng và khởi chạy workflow | [pipeline.py](src/lambdas/siemsoar/pipeline.py) · [dispatch.py](src/lambdas/siemsoar/dispatch.py) · [storage](src/lambdas/siemsoar/storage/) |
| 4. Đọc thông tin tài nguyên và kiểm tra phạm vi | [enrich.py](src/lambdas/handlers/enrich.py) · [scope.py](src/lambdas/siemsoar/analysis/scope.py) |
| 5. Xét duyệt và kiểm tra lại | [approval.py](src/lambdas/siemsoar/decision/approval.py) · [preflight.py](src/lambdas/handlers/preflight.py) |
| 6. Ứng phó và khôi phục | [contain.py](src/lambdas/handlers/contain.py) · [restore.py](src/lambdas/handlers/restore.py) · [actions.py](src/lambdas/siemsoar/response/actions.py) |

Step Functions điều phối các bước trong [workflow](src/workflow/case_workflow.asl.json). Chỉnh [mã sinh workflow](tools/gen_asl.py) và [playbook](tools/playbooks/), sau đó chạy `python -m tools.gen_asl` để cập nhật JSON.

## Tìm theo công việc

| Công việc | Thư mục |
|---|---|
| Phát triển SOAR | [src/lambdas/handlers](src/lambdas/handlers/) · [src/lambdas/siemsoar](src/lambdas/siemsoar/) |
| Triển khai AWS và cấu hình máy lab | [infra](infra/) · [infra/hosts](infra/hosts/) |
| Quản lý quy tắc phát hiện | [rules](rules/) · [hướng dẫn](docs/detection-as-code.md) |
| Điều tra cảnh báo và vận hành | [tools](tools/) · [runbook](docs/runbook.md) · [điều tra](docs/investigation.md) |
| Thực nghiệm và phân tích số liệu | [simulation](simulation/) · [evaluation](evaluation/) · [lab](lab/) |
| Kiểm thử | [tests](tests/) · [GitHub Actions](.github/workflows/) |

## Lệnh thường dùng

Chạy từ thư mục gốc. Gõ `python -m tools` để xem danh sách lệnh. Nếu chỉ nhập tên nhóm lệnh, CLI hiện hướng dẫn.

| Mục đích | Lệnh |
|---|---|
| Xem các đường ứng phó đã biên dịch | `python -m tools soar playbooks` |
| Kiểm tra quy tắc | `python -m tools rules lint` |
| Xem hướng dẫn quản lý lab | `python -m tools lab --help` |
| Đối chiếu dữ liệu ngoại tuyến | `python -m tools validate --offline cases.json runs.json` |
| Tạo báo cáo ngoại tuyến | `python -m tools report --offline cases.json runs.json --out reports` |

Các lệnh cũ như `python -m tools.soarctl` và `python -m evaluation.evaluate` vẫn dùng được. Xem [cấu trúc phần đánh giá](docs/evaluation.md).

## Kiểm tra cục bộ

```sh
python -m pip install -r requirements-dev.txt
python -m tools.gen_asl --check
python -m pytest tests/unit/test_pipeline.py tests/unit/test_workflow.py
```

Các bài trên sử dụng AWS giả lập. Trước khi chạy lab thật, kiểm tra `DRY_RUN` và [điều kiện duyệt theo nguồn](lab/README.md).

[Sơ đồ và đối chiếu đề cương](docs/project.md) · [Kiến trúc](docs/architecture.md) · [Đánh giá](docs/validation.md) · [Giới hạn](docs/limitations.md)
