"""The demo's printed next steps must work from where the README runs them."""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "gmail" / "demo.py"
STORE = DEMO.parent / "demo_store.jsonl"


def test_demo_store_path_is_valid_from_repo_root():
    proc = subprocess.run([sys.executable, str(DEMO), "agent"], cwd=ROOT, capture_output=True, text=True, check=True)
    paths = re.findall(r"--store (\S+) list", proc.stdout)
    assert paths, proc.stdout
    assert (ROOT / paths[0]).resolve() == STORE.resolve()


def test_readme_store_path_matches_demo():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    shown = set(re.findall(r"--store (\S+) (?:list|approve)", readme))
    assert shown == {"examples/gmail/demo_store.jsonl"}
