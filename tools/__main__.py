"""One entry point for the lab. Import only the implementation requested by the operator."""
import argparse
import sys
from importlib import import_module

COMMANDS = {
    "soar": ("tools.soarctl", "Điều tra, xem playbook và xử lý quyết định của người duyệt"),
    "rules": ("tools.rulesctl", "Kiểm tra, đóng gói và quản lý quy tắc"),
    "lab": ("tools.labctl", "Quản lý phiên lab AWS"),
    "report": ("evaluation.evaluate", "Tính chỉ số từ AWS hoặc tệp ngoại tuyến"),
    "validate": ("evaluation.validation", "Đối chiếu lượt thử với kỳ vọng đã ghi trước"),
    "experiment": ("evaluation.experiment", "Lập và đánh giá kế hoạch thực nghiệm"),
    "analysis": ("evaluation.analysis", "Kiểm tra nguồn, bằng chứng và chính sách trên AWS"),
    "assurance": ("evaluation.assurance", "Kiểm tra luồng tiếp nhận và lịch sử xử lý"),
    "readiness": ("evaluation.readiness", "Đối chiếu phạm vi ATT&CK và bằng chứng"),
    "iam": ("evaluation.iam_review", "Mô phỏng quyền IAM trên AWS"),
    "sysmon": ("evaluation.sysmon_shadow", "Đối chiếu log Sysmon với Sigma ngoại tuyến"),
    "benchmark": ("evaluation.load_test", "Đo tải cục bộ bằng AWS giả lập"),
}


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in COMMANDS:
        help_text = "\n".join(f"  {key:12} {info}" for key, (_, info) in COMMANDS.items())
        parser = argparse.ArgumentParser(prog="python -m tools", usage="%(prog)s <lệnh> [tham số]",
                                         formatter_class=argparse.RawDescriptionHelpFormatter,
                                         description=help_text, epilog="Xem chi tiết bằng python -m tools <lệnh> --help")
        if args and args[0] not in ("--help", "-h"):
            parser.error(f"Lệnh không hợp lệ: {args[0]}")
        parser.print_help()
        return 0
    module, _ = COMMANDS[args[0]]
    # argparse derives usage from argv[0]. Restore it even when --help raises SystemExit.
    original = sys.argv[0]
    try:
        sys.argv[0] = f"python -m tools {args[0]}"
        return import_module(module).main(args[1:] or ["--help"]) or 0
    finally:
        sys.argv[0] = original


if __name__ == "__main__":
    if sys.platform == "win32":
        for stream in (sys.stdout, sys.stderr):
            stream.reconfigure(encoding="utf-8")
    raise SystemExit(main())
