# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Load a capture into QuReddy App Wire Trace as an offline replay run.

    python load_wiretrace.py <capture> <run-id> <detail text> [keylog]

With a key log, editcap embeds it in the pcapng so TShark decrypts the session.
"""

from __future__ import annotations

import csv
import json
import os
import subprocess
import sys
from pathlib import Path

FIELDS = (
    "frame.number",
    "frame.time_relative",
    "ip.src",
    "ipv6.src",
    "tcp.srcport",
    "udp.srcport",
    "ip.dst",
    "ipv6.dst",
    "tcp.dstport",
    "udp.dstport",
    "_ws.col.Protocol",
    "_ws.col.Info",
    "frame.len",
)
capture, run_id, detail = sys.argv[1:4]
keylog = sys.argv[4] if len(sys.argv) > 4 else None
wire = Path.home() / ".qureddy-app" / "runs" / run_id / "wire"
wire.mkdir(parents=True, mode=0o700, exist_ok=False)
target = wire / "capture.pcapng"
args = (
    ["editcap"] + (["--inject-secrets", f"tls,{keylog}"] if keylog else []) + [capture, str(target)]
)
subprocess.run(args, check=True)
argv = [
    "tshark",
    "-r",
    str(target),
    "-T",
    "fields",
    "-E",
    "separator=/t",
    "-E",
    "quote=d",
    "-E",
    "occurrence=f",
]
for field in FIELDS:
    argv += ["-e", field]
rows = csv.reader(
    subprocess.run(argv, capture_output=True, text=True, check=True).stdout.splitlines(),
    delimiter="\t",
    quotechar='"',
)
frames = [
    {
        "number": v[0],
        "time": v[1],
        "source": f"{v[2] or v[3]}:{v[4] or v[5]}",
        "destination": f"{v[6] or v[7]}:{v[8] or v[9]}",
        "protocol": v[10],
        "info": v[11][:240],
        "length": v[12],
    }
    for v in rows
]
projection = {
    "canonical_evaluation": "",
    "detail": detail,
    "frames": frames,
    "protocol": "tls",
    "run_id": run_id,
    "schema_version": 1,
    "state": "captured",
}
(wire / "projection.json").write_text(json.dumps(projection, indent=1), encoding="utf-8")
os.chmod(target, 0o600)
os.chmod(wire / "projection.json", 0o600)
print(f"http://127.0.0.1:7860/wiretrace/trace.html?run={run_id}&v=1  ({len(frames)} frames)")
