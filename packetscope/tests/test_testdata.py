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
    assert [p.name for p in written] == sorted(p.name for p in TESTDATA.glob("*.pcap*"))
    for path in written:
        if path.read_bytes() != (TESTDATA / path.name).read_bytes():
            pytest.fail(
                f"testdata/{path.name} is stale: run `uv run python testdata/make_testdata.py`"
            )
