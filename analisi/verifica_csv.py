"""Verifica dei riepiloghi del benchmark esteso, senza librerie esterne."""
import csv, math, statistics
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1] / "evidenze"
for pc in (1, 2):
    folder = ROOT / f"PC{pc}"
    with next(folder.glob("*raw*.csv")).open(newline="", encoding="utf-8-sig") as f:
        data = list(csv.DictReader(f))
    keys = {(r["mode"], r["policy"], r["trial"], r["request"]) for r in data}
    assert len(data) == len(keys) == 36000
    groups = {(m,p): [r for r in data if r["mode"] == m and r["policy"] == p] for m in ("http","https","mtls") for p in ("new","persistent")}
    for (m,p), group in groups.items():
        assert len(group) == 6000
        for trial in range(1,31):
            assert {int(r["request"]) for r in group if int(r["trial"]) == trial} == set(range(1,201))
        for r in group:
            assert abs(float(r["total_ms"]) - float(r["request_ms"]) - float(r["setup_ms"] or 0)) < 1e-8
            if m != "http":
                assert r["tls_version"] == "TLSv1.3" and r["cipher"] == "TLS_AES_256_GCM_SHA384"
    with next(folder.glob("*summary*.csv")).open(newline="", encoding="utf-8-sig") as f:
        summary = list(csv.DictReader(f))
    for s in summary:
        g = groups[s["mode"], s["policy"]]
        field = s["metric"]
        if field == "steady_request_ms":
            values = sorted(float(r["request_ms"]) for r in g if int(r["request"]) > 1)
        else:
            values = sorted(float(r[field]) for r in g if r[field] != "")
        assert len(values) == int(s["n"])
        for key, v in [("median_ms", statistics.median(values)), ("p95_ms", values[math.ceil(0.95 * len(values))-1]), ("mean_ms", statistics.mean(values))]:
            assert abs(v - float(s[key])) < 0.0000051, (pc, s, key, v)
    print(f"PC{pc}: 36.000 richieste; 30 trial; riepiloghi verificati; nessun duplicato.")
print("72.000 richieste complessive verificate.")
