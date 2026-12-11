"""The committed captures in testdata/ must match what make_testdata.py writes."""

import importlib.util
from pathlib import Path

import pytest

TESTDATA = Path(__file__).resolve().parent.parent / "testdata"


def test_committed_captures_are_current(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("make_testdata", TESTDATA / "make_testdata.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    written = module.write_all(tmp_path)
    names = [p.relative_to(tmp_path).as_posix() for p in written]
    assert names == [
        p.relative_to(TESTDATA).as_posix() for p in sorted(TESTDATA.glob("**/*.pcap*"))
    ]
    for path, name in zip(written, names, strict=True):
        if path.read_bytes() != (TESTDATA / name).read_bytes():
            pytest.fail(f"testdata/{name} is stale: run `uv run python testdata/make_testdata.py`")
