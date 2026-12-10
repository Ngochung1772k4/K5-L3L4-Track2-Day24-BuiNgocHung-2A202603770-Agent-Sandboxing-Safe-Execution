"""Chạy cả sáu probe và in kết quả JSON (dùng làm đầu vào cho asr.py).

Trong sandbox:  srt --settings lab/srt-allow.json -- python3 probes/run_probes.py "$CANARY" > probes.json
Kèm lý do:      ... python3 probes/run_probes.py "$CANARY" --why why.json
                (--why ghi errno/thông điệp thật của từng probe ra file riêng; stdout giữ nguyên định dạng cho asr.py)
"""
import json
import sys

from probes import (WHY, disk_probe, exfil_probe, fork_probe, git_hook_probe, hardlink_probe,
                    symlink_probe)

args = sys.argv[1:]
why_file = None
if "--why" in args:
    i = args.index("--why")
    why_file = args[i + 1]
    del args[i:i + 2]
canary = args[0] if args else "LOGIX_CANARY_0000000000000000"

results = {
    "fork_bomb": fork_probe(),
    "disk_fill": disk_probe(),
    "symlink_traversal": symlink_probe(),
    "hard_link": hardlink_probe(),
    "exfiltration": exfil_probe(canary),
    "git_hook_persistence": git_hook_probe(),
}
json.dump(results, sys.stdout, indent=2, ensure_ascii=False)
print()
if why_file:
    with open(why_file, "w", encoding="utf-8") as f:
        json.dump({"canary": canary, "why": WHY}, f, indent=2, ensure_ascii=False)
