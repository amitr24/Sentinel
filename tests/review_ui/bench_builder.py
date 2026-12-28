"""Time scripts/build_website_data.py on inert synthetic scan bundles.

Usage: python tests/review_ui/bench_builder.py [path/to/build_website_data.py] [samples]
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import math
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATUSES = ("strongly_supported", "inconclusive", "refuted", None)


def synthetic_bundle(count: int) -> dict:
    filler = "Filler. " * 20
    warnings = [f"[services/area-{i % 3}] Synthetic warning {i}. {filler}" for i in range(36)]
    assets, candidates, findings, evidence = [], [], [], []
    for index in range(count):
        candidate_id, path = f"candidate:{index:064x}", f"services/area-{index % 3}/f_{index}.py"
        refs = [f"evidence-{index}-{n}" for n in range(6)]
        assets.append({"asset_id": f"a{index}", "path": path, "node_type": "SOURCE_FILE"})
        evidence += [
            {
                "evidence_id": ref,
                "producer": "synthetic",
                "source_path": path,
                "start_line": n + 1,
                "end_line": n + 2,
                "content_sha256": "0" * 64,
                "assertion_origin": "observed",
                "summary": "Synthetic.",
            }
            for n, ref in enumerate(refs)
        ]
        candidates.append(
            {
                "candidate_id": candidate_id,
                "asset_id": f"a{index}",
                "node": path,
                "vulnerability_id": f"CWE-{990000 + index % 20}",
                "vulnerability_name": "Synthetic weakness",
                "hypothesis": "Synthetic hypothesis. " * 8,
                "investigation_priority": round(1 - index / count, 2),
                "candidate_status": "potential",
                "observed_evidence_refs": refs[:1],
                "untested_preconditions": ["synthetic precondition"],
                "coverage_warnings": warnings,
            }
        )
        if status := STATUSES[index % 4]:
            findings.append(
                {
                    "finding_id": f"finding-{index}",
                    "candidate_id": candidate_id,
                    "verification_status": status,
                    "analyst_summary": "Synthetic review. " * 15,
                    "source_sink_evidence_refs": refs,
                    "criticality": "low",
                }
            )
    snapshot = {"snapshot_id": "synthetic", "commit_sha": "0" * 40}
    graph = {"assets": assets, "edges": [], "evidence": evidence, "snapshot": snapshot}
    return {"graph": graph, "candidates": candidates, "findings": findings}


def main() -> None:
    script = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "scripts/build_website_data.py"
    samples = int(sys.argv[2]) if len(sys.argv) > 2 else 10
    spec = importlib.util.spec_from_file_location("builder", script)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    for count in (58, 1000, 5000):
        with tempfile.TemporaryDirectory() as folder:
            bundle, assets, rows = (Path(folder) / n for n in ("bundle.json", "a.js", "m.js"))
            bundle.write_text(json.dumps(synthetic_bundle(count)), encoding="utf-8")
            expected = str(-(-count // 4))
            sys.argv = ["build", str(bundle), "--assets", str(assets), "--module-one", str(rows)]
            sys.argv += ["--expected-high-evidence", expected]
            times = []
            for _ in range(samples):
                started = time.perf_counter()
                with contextlib.redirect_stdout(io.StringIO()):
                    builder.main()
                times.append((time.perf_counter() - started) * 1000)
            times.sort()
            p50, p95 = (times[math.ceil(samples * p) - 1] for p in (0.5, 0.95))
            size = rows.stat().st_size / 1e6
            timing = f"p50 {p50:8.1f} ms  p95 {p95:8.1f} ms"
            print(f"{count:5} issues  {timing}  queue file {size:6.2f} MB")


if __name__ == "__main__":
    main()
