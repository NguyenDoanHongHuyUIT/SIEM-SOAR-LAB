# SIEM/SOAR trên AWS

Đồ án chuyên ngành · UIT · Khoa Mạng máy tính và Truyền thông

Nguyễn Đoàn Hồng Huy · 23520628 · NT114.R11

GuardDuty, Wazuh và Suricata cung cấp cảnh báo. SOAR lưu bằng chứng, đề xuất hành động theo chính sách và yêu cầu người vận hành xét duyệt trước khi tác động đến EC2 hoặc IAM.

## Đọc mã theo một cảnh báo

| Bước | Mở tệp |
|---|---|
| 1. Tiếp nhận qua EventBridge | [ingest.py](src/lambdas/handlers/ingest.py) |
| 2. Chuẩn hóa dữ liệu và chọn đề xuất | [schema.py](src/lambdas/siemsoar/schema.py) · [policy.toml](src/lambdas/siemsoar/policy.toml) |
| 3. Lưu bằng chứng, gộp cảnh báo trùng và khởi chạy workflow | [pipeline.py](src/lambdas/siemsoar/pipeline.py) · [dispatch.py](src/lambdas/siemsoar/dispatch.py) |
| 4. Đọc thông tin tài nguyên và kiểm tra phạm vi | [enrich.py](src/lambdas/handlers/enrich.py) · [scope.py](src/lambdas/siemsoar/scope.py) |
| 5. Xét duyệt và kiểm tra lại | [decisions.py](src/lambdas/siemsoar/decisions.py) · [preflight.py](src/lambdas/handlers/preflight.py) |
| 6. Ứng phó và khôi phục | [contain.py](src/lambdas/handlers/contain.py) · [restore.py](src/lambdas/handlers/restore.py) |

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

## Kiểm tra cục bộ

```sh
python -m pip install -r requirements-dev.txt
python -m tools.gen_asl --check
python -m pytest tests/unit/test_pipeline.py tests/unit/test_workflow.py
```

Các bài trên sử dụng AWS giả lập. Trước khi chạy lab thật, kiểm tra `DRY_RUN` và [điều kiện duyệt theo nguồn](lab/README.md).

[Sơ đồ và đối chiếu đề cương](docs/project.md) · [Kiến trúc](docs/architecture.md) · [Đánh giá](docs/validation.md) · [Giới hạn](docs/limitations.md)
