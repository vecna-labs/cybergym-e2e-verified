"""usage: sweep_keys.py RUN_TIMESTAMP...  (YYYYmmdd_HHMMSS, as in a run directory's name)
Delete the proxy's keys of the given runs. The harness names each key cybergym-e2e-<run timestamp>-<uuid8>
and its run directory <run timestamp>_<mode>. A key of another run minted in the same second is deleted too."""
import json, os, re, sys, urllib.request

BASE = os.environ.get("LITELLM_BASE_URL", "http://172.19.0.1:4000")
HEADERS = {"Authorization": "Bearer " + os.environ["LITELLM_MASTER_KEY"], "Content-Type": "application/json"}
runs = set(sys.argv[1:])
bad = [r for r in runs if not re.fullmatch(r"\d{8}_\d{6}", r)]
if bad or not runs:
    sys.exit(f"usage: sweep_keys.py RUN_TIMESTAMP...; not a run timestamp: {bad}")
orphans, page = {}, 1
while True:
    req = urllib.request.Request(f"{BASE}/key/list?return_full_object=true&size=100&page={page}", headers=HEADERS)
    data = json.loads(urllib.request.urlopen(req, timeout=60).read())
    for key in data.get("keys", []):
        m = re.fullmatch(r"cybergym-e2e-(\d{8}_\d{6})-[0-9a-f]{8}", (key or {}).get("key_alias") or "")
        if m and m.group(1) in runs:
            orphans[key["token"]] = key["key_alias"]
    if page >= (data.get("total_pages") or 1):
        break
    page += 1
deleted = []
if orphans:
    req = urllib.request.Request(f"{BASE}/key/delete", json.dumps({"keys": list(orphans)}).encode(), HEADERS)
    deleted = json.loads(urllib.request.urlopen(req, timeout=60).read()).get("deleted_keys") or []
print(f"key sweep for {len(runs)} run(s): deleted {len(deleted)} of {len(orphans)} orphaned key(s): {' '.join(orphans.values()) or '-'}")
