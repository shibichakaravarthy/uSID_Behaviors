"""Planning must cover the metadata used before packet acquisition starts."""

from pathlib import Path

import pytest

from srv6obs import pipeline
from srv6obs.run import _write_expected

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('policy_id', ['P01', 'P02', 'P03'])
@pytest.mark.parametrize('representation', ['classic', 'usid'])
def test_each_plan_can_write_its_expected_execution(tmp_path, policy_id, representation):
    plan = pipeline.plan_run(policy_id, representation, ROOT, experiment='E1')
    _write_expected(plan, tmp_path)
    assert (tmp_path / 'expected' / 'expected_execution.json').is_file()
    assert (tmp_path / 'expected' / 'representation.json').is_file()


def test_classic_planning_rejects_missing_usid_geometry(monkeypatch):
    allocation = pipeline.load_allocation(ROOT / 'catalogue' / 'sid_allocation.yaml')
    del allocation['sid_geometry']['usid']['End.X']
    monkeypatch.setattr(pipeline, 'load_allocation', lambda path: allocation)
    with pytest.raises(ValueError, match='no explicit SID geometry for usid/End.X'):
        pipeline.plan_run('P01', 'classic', ROOT, experiment='E1')
