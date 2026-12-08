import json
import os
from pathlib import Path

summary = {"service": "LingServer", "status": "ok"}
artifact = Path(os.environ["LING_ARTIFACT_DIR"]) / "result.json"
artifact.write_text(json.dumps(summary, ensure_ascii=False) + "\n", encoding="utf-8")
print("LingServer project runner is ready.")
