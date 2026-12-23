"""Struts konteynerindeki süreçleri izler ve java'nın başlattığı
yeni süreçleri JSON olarak kaydeder. İzole lab içindir."""
import argparse
import json
import os
import time
from datetime import datetime, timezone


def read_process(pid):
    """Bir pid için (ad, ppid) döndürür; süreç kaybolduysa None."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as stat_file:
            data = stat_file.read()
    except (FileNotFoundError, ProcessLookupError):
        return None
    name = data[data.index("(") + 1:data.rindex(")")]
    rest = data[data.rindex(")") + 2:].split()
    ppid = int(rest[1])
    return name, ppid


def snapshot():
    """Şu anki tüm süreçler: {pid: (ad, ppid)}."""
    procs = {}
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            info = read_process(int(entry))
            if info:
                procs[int(entry)] = info
    return procs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    parser.add_argument("--watch", default="java",
                        help="yalnizca bu surecin baslattiklari kaydedilir")
    args = parser.parse_args()

    seen = set(snapshot())
    with open(args.output, "a", encoding="utf-8") as out:
        while True:
            current = snapshot()
            for pid, (name, ppid) in current.items():
                if pid in seen:
                    continue
                seen.add(pid)
                parent = current.get(ppid)
                initiator = parent[0] if parent else "?"
                if initiator == args.watch:
                    record = {
                        "time": datetime.now(timezone.utc).isoformat(),
                        "name": name,
                        "initiator": initiator,
                    }
                    out.write(json.dumps(record) + "\n")
                    out.flush()
            time.sleep(1)


if __name__ == "__main__":
    main()