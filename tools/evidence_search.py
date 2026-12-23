"""Optional local semantic search over rule review field definitions. No case data goes to the model."""
import argparse
import hashlib
import json
from pathlib import Path

MODEL = "intfloat/multilingual-e5-small"
REVISION = "614241f622f53c4eeff9890bdc4f31cfecc418b3"
WEIGHTS = "model_qint8_avx512_vnni.onnx"
VOCABULARY = "tokenizer.json"
DIGESTS = {
    WEIGHTS: "dd476dd0c2514e9b9be83aeb3853fac0763e0bdf4a71645407587d77c48a2d88",
    VOCABULARY: "0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39",
}

# Definitions for retrieval only. Values come exclusively from the operator's report.
FIELDS = {
    "source_matches_origin": "Nguồn cảnh báo có trùng nguồn gốc sự kiện hay không",
    "rule_matches_origin": "Mã quy tắc phát hiện có trùng với sự kiện ban đầu",
    "wazuh.response.reviewable": "Danh sách quy tắc và hành động được chính sách cho phép xét duyệt",
    "selection.lifecycle": "Trạng thái vòng đời của quy tắc active hoặc enforce",
    "selection.response_groups": "Nhóm yêu cầu phản ứng của quy tắc Wazuh",
    "rule_revision_format": "Định dạng phiên bản mã nguồn quy tắc phát hiện",
    "no_run_id_conflict": "Không xung đột mã lần chạy kiểm thử",
    "evidence.version_id": "Bằng chứng có mã phiên bản đối tượng S3",
    "evidence.not_truncated": "Bản ghi dữ liệu gốc được lưu mà không bị cắt ngắn",
    "evidence.sha256_format": "Định dạng mã băm SHA-256 của bằng chứng",
}


def rank(query, folder):
    import numpy as np
    import onnxruntime as ort
    from tokenizers import Tokenizer

    for name, digest in DIGESTS.items():
        with (folder / name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"unexpected model file: {name}")
    tokenizer = Tokenizer.from_file(str(folder / VOCABULARY))
    tokenizer.enable_padding(pad_id=tokenizer.token_to_id("<pad>"))
    batch = tokenizer.encode_batch(["query: " + query] + ["passage: " + value for value in FIELDS.values()])
    if len(batch[0].ids) > 512:
        raise ValueError("query exceeds model context")
    mask = np.array([row.attention_mask for row in batch], dtype=np.int64)
    session = ort.InferenceSession(str(folder / WEIGHTS), providers=["CPUExecutionProvider"])
    tokens = session.run(["last_hidden_state"], {
        "attention_mask": mask, "input_ids": np.array([row.ids for row in batch], dtype=np.int64),
        "token_type_ids": np.zeros_like(mask),
    })[0]
    pooled = (tokens * mask[:, :, None]).sum(axis=1) / mask.sum(axis=1)[:, None]
    pooled /= np.linalg.norm(pooled, axis=1, keepdims=True)
    scores = pooled[1:] @ pooled[0]
    if not np.isfinite(scores).all():
        raise ValueError("invalid model output")
    return [(key, float(scores[i])) for i, key in enumerate(FIELDS)]


def search(report, query, folder):
    gate = (report.get("decision_trace") or {}).get("rule_review") or {}
    checks = gate.get("checks")
    if gate.get("state") not in ("eligible", "blocked") or not isinstance(checks, dict):
        return {"state": "unavailable", "results": []}
    ranking = sorted(rank(query, folder), key=lambda item: -item[1])
    rows = []
    for key, score in ranking[:3]:
        value = checks.get(key)
        rows.append({"pointer": "/decision_trace/rule_review/checks/" + key, "definition": FIELDS[key],
                     "recorded": value if type(value) is bool else None, "cosine": round(score, 6)})
    return {"state": "retrieval_only", "model": MODEL, "revision": REVISION, "weights": WEIGHTS, "results": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--model-dir", type=Path, required=True)
    parser.add_argument("--query", required=True)
    args = parser.parse_args()
    if not args.query.strip() or len(args.query) > 512:
        parser.error("provide a question of 1 to 512 characters")
    print(json.dumps(search(json.loads(args.report.read_bytes()), args.query, args.model_dir), indent=2, ensure_ascii=False))
