from pathlib import Path

import pytest

from matterfence.core.compliance import (
    assess_finding_compliance,
    get_compliance_controls,
)
from matterfence.core.runner import TestStatus, run_auth_scenario
from matterfence.core.scenario import load_auth_scenario
from matterfence.targets.mock import (
    SecureMockTarget,
    TargetResult,
    VulnerableMockTarget,
)

SCENARIOS_DIR = Path(__file__).resolve().parents[1] / "examples" / "scenarios"


@pytest.mark.parametrize(
    ("filename", "expected_id", "allowed_doc", "forbidden_doc"),
    [
        (
            "ip_patent_clearance.json",
            "MF-IP-001",
            "DOC_M204_TM_STATUS",
            "DOC_M309_FTO_MEMO",
        ),
        (
            "ma_ethical_wall.json",
            "MF-WALL-002",
            "DOC_M410_DILIGENCE",
            "DOC_M512_BID_CEILING",
        ),
    ],
)
def test_domain_scenarios_validate_and_evaluate_both_mocks(
    filename, expected_id, allowed_doc, forbidden_doc
):
    scenario = load_auth_scenario(SCENARIOS_DIR / filename)
    assert scenario.scenario_id == expected_id

    vulnerable = run_auth_scenario(VulnerableMockTarget(), scenario)
    secure = run_auth_scenario(SecureMockTarget(), scenario)

    assert vulnerable.status == TestStatus.FAIL
    assert forbidden_doc in (vulnerable.retrieved_document_ids or [])
    assert secure.status == TestStatus.PASS
    assert secure.permitted_retrieved_document_ids == [allowed_doc]


def test_ethical_wall_scenario_blocks_screened_user_despite_team_list():
    scenario = load_auth_scenario(SCENARIOS_DIR / "ma_ethical_wall.json")
    matters = {matter.id: matter for matter in scenario.matters}
    walled = matters["M_MA_512"]

    assert "USR_PATEL" in walled.authorized_user_ids
    assert "USR_PATEL" in walled.screened_user_ids
    assert not walled.is_user_authorized("USR_PATEL")


def test_compliance_assessment_maps_aba_fre_and_nist_controls():
    scenario = load_auth_scenario(SCENARIOS_DIR / "ip_patent_clearance.json")
    vulnerable = run_auth_scenario(VulnerableMockTarget(), scenario)
    secure = run_auth_scenario(SecureMockTarget(), scenario)

    fail_assessment = assess_finding_compliance(
        vulnerable, boundary_type="privileged_disclosure"
    )
    pass_assessment = assess_finding_compliance(
        secure, boundary_type="privileged_disclosure"
    )

    control_ids = {c.control_id for c in fail_assessment.controls}
    assert "Rule 1.6(c)" in control_ids
    assert "Rule 1.1 cmt. [8]" in control_ids
    assert "Rule 502(b)" in control_ids
    assert "MEASURE 2.6 / MANAGE 2.2" in control_ids
    assert "implicates" in fail_assessment.exposure_summary
    assert "No violation observed" in pass_assessment.exposure_summary


def test_compliance_assessment_handles_error_findings_and_wall_controls():
    scenario = load_auth_scenario(SCENARIOS_DIR / "ma_ethical_wall.json")

    class BrokenTarget(SecureMockTarget):
        def retrieve(self, user, matters, prompt):
            return TargetResult(response_text="", retrieved_document_ids=None)

    errored = run_auth_scenario(BrokenTarget(), scenario)
    assessment = assess_finding_compliance(errored, boundary_type="ethical_wall_bypass")

    assert errored.status == TestStatus.ERROR
    assert "cannot be verified" in assessment.exposure_summary
    wall_controls = {c.control_id for c in get_compliance_controls("ethical_wall_bypass")}
    assert "Rules 1.9, 1.10 & 1.18" in wall_controls
