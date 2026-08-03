"""Stage file I/O: atomic JSON read/write, plus append-only JSONL for captures."""
import json
import os
import tempfile


def read_stage(path):
    with open(path) as f:
        return json.load(f)


def write_stage(path, records):
    """Write records to path atomically: write to a temp file in the same
    directory, then rename. A failure mid-write never leaves a partial file
    at the destination.
    """
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(records, f, indent=2)
        os.replace(tmp_path, path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def read_jsonl(path):
    """Read a JSONL file into a list of records. Missing file -> []."""
    if not os.path.exists(path):
        return []
    records = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def append_jsonl(path, record):
    """Append one record as a JSON line, creating parent dirs as needed."""
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    with open(path, "a") as f:
        f.write(json.dumps(record) + "\n")
