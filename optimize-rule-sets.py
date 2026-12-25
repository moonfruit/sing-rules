#!/usr/bin/env python
import json
import sys
from pathlib import Path

from common import optimize_domains


def optimize_file(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    # v1 编译时会把无点后缀重新展开成精确域名和带点后缀。
    data["version"] = max(data["version"], 2)
    data["rules"] = [optimize_domains(rule) for rule in data["rules"]]
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    for filename in sys.argv[1:]:
        optimize_file(Path(filename))
