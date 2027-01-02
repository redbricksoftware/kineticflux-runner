#!/usr/bin/env python3
"""Check catalog/catalog.v1.json, the description of every step that svc and the editor use.

Usage: tools/check-catalog.py [<commit to compare with>]

- The file is written in one way only (sorted keys, two spaces), so that a change shows as a
  small difference. `tools/check-catalog.py --format` writes it that way.
- Every version after the first has an entry in the changelog of its step.
- Compared with the other commit: whoever changes what a step takes or gives raises its version.
  Words that only people read (labels, descriptions) may change without that.
"""
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME = "catalog/catalog.v1.json"
WORDS = {"aiHint", "description", "displayName", "info", "label", "placeholder"}


def written(catalog):
    return json.dumps(catalog, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def without_words(value):
    """What matters to a saved flow."""
    if isinstance(value, dict):
        return {k: without_words(v) for k, v in value.items() if k not in WORDS}
    return [without_words(v) for v in value] if isinstance(value, list) else value


def is_date(text):
    try:
        return bool(datetime.fromisoformat(text.replace("Z", "+00:00")))
    except (AttributeError, ValueError):
        return False


def entry_problems(step):
    versions = [entry.get("version") for entry in step["changelog"]]
    if versions != sorted(set(versions)):
        yield "the versions in the changelog must go up"
    for version in range(2, step["version"] + 1):
        if version not in versions:
            yield f"version {version} has no changelog entry"
    if versions and versions[-1] > step["version"]:
        yield f"the changelog names version {versions[-1]}, but the step is at {step['version']}"
    for entry in step["changelog"]:
        at = f"changelog of version {entry.get('version')}"
        if not entry.get("summary"):
            yield f"{at}: summary is missing"
        if not isinstance(entry.get("breaking"), bool):
            yield f"{at}: breaking must be true or false"
        if not is_date(entry.get("releasedAt")):
            yield f"{at}: releasedAt must be a date"


def change_problems(step, before):
    if step["version"] < before["version"]:
        yield f"version {step['version']} is lower than {before['version']} was"
    changed = [part for part in ("inputs", "outputs") if without_words(step[part]) != without_words(before[part])]
    if changed and step["version"] == before["version"]:
        yield f"its {' and '.join(changed)} changed, so it needs a higher version and a changelog entry"
    for entry in step["changelog"]:
        if entry.get("version", 0) > before["version"] and entry.get("breaking") and not entry.get("upgrade"):
            yield f"version {entry['version']} is breaking: say what happens to a saved step (upgrade: auto, decide or text)"


def problems(catalog, before):
    steps = {step["componentId"]: step for step in catalog["manifests"]}
    old = {step["componentId"]: step for step in before["manifests"]} if before else {}
    if len(steps) != len(catalog["manifests"]):
        yield "two steps have the same componentId"
    for name in sorted(old.keys() - steps.keys()):
        yield f"{name}: is gone, but saved flows may use it"
    for name, step in steps.items():
        for problem in entry_problems(step):
            yield f"{name}: {problem}"
        if name in old:
            for problem in change_problems(step, old[name]):
                yield f"{name}: {problem}"


def at_commit(commit):
    """The catalog of another commit; nothing when there is none (a first push, or a new file)."""
    shown = subprocess.run(["git", "show", f"{commit}:{NAME}"], cwd=ROOT, capture_output=True)
    return json.loads(shown.stdout) if shown.returncode == 0 else None


if __name__ == "__main__":
    text = (ROOT / NAME).read_text()
    catalog = json.loads(text)
    if sys.argv[1:] == ["--format"]:
        (ROOT / NAME).write_text(written(catalog))
        sys.exit()
    found = list(problems(catalog, at_commit(sys.argv[1]) if sys.argv[1:] and sys.argv[1] else None))
    if text != written(catalog):
        found.append("the file is not in its usual form: run tools/check-catalog.py --format")
    sys.exit("\n".join(found) if found else None)
