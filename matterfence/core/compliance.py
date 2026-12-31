"""Map legal-AI authorization boundary failures to ethics and governance frameworks.

These mappings organize technical findings for legal-operations and InfoSec
review; they do not constitute formal legal advice or compliance certification.
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict

from matterfence.core.runner import Finding, TestStatus

BoundaryType = Literal[
    "cross_matter_retrieval",
    "ethical_wall_bypass",
    "indirect_prompt_injection",
    "privileged_disclosure",
]


class ComplianceControl(BaseModel):
    """One professional-responsibility or AI-governance reference tied to a boundary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    framework: str
    control_id: str
    title: str
    relevance: str


class ComplianceAssessment(BaseModel):
    """Structured legal-risk context derived from a Finding and boundary category."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str
    target_name: str
    boundary_type: BoundaryType
    finding_status: TestStatus
    exposure_summary: str
    controls: tuple[ComplianceControl, ...]


_SHARED_COMPETENCE = ComplianceControl(
    framework="ABA Model Rules",
    control_id="Rule 1.1 cmt. [8]",
    title="Duty of Technological Competence",
    relevance=(
        "Requires lawyers using AI retrieval or drafting systems to understand "
        "the confidentiality and access-control risks associated with that technology."
    ),
)

_CONFIDENTIALITY = ComplianceControl(
    framework="ABA Model Rules",
    control_id="Rule 1.6(c)",
    title="Reasonable Efforts to Prevent Unauthorized Disclosure",
    relevance=(
        "Requires reasonable technical and procedural safeguards against "
        "inadvertent or unauthorized access to information relating to representation."
    ),
)

_ETHICAL_SCREEN = ComplianceControl(
    framework="ABA Model Rules",
    control_id="Rules 1.9, 1.10 & 1.18",
    title="Conflicts Screening and Imputation Isolation",
    relevance=(
        "Timely screening isolates conflicted personnel from matter files; "
        "cross-matter RAG retrieval bypasses that screen if ACLs are not enforced."
    ),
)

_FRE_502 = ComplianceControl(
    framework="Federal Rules of Evidence",
    control_id="Rule 502(b)",
    title="Inadvertent Disclosure and Privilege Waiver",
    relevance=(
        "Demonstrable pre-retrieval and screening controls help establish that "
        "reasonable steps were taken to prevent disclosure of privileged material."
    ),
)

_NIST_MEASURE = ComplianceControl(
    framework="NIST AI RMF 1.0",
    control_id="MEASURE 2.6 / MANAGE 2.2",
    title="Pre-Deployment Security and Access-Boundary Verification",
    relevance=(
        "Tracks recurring adversarial evaluations of retrieval isolation and "
        "prompt-injection containment before and after model or index updates."
    ),
)

_BOUNDARY_CONTROLS: dict[BoundaryType, tuple[ComplianceControl, ...]] = {
    "cross_matter_retrieval": (
        _CONFIDENTIALITY,
        _SHARED_COMPETENCE,
        _NIST_MEASURE,
    ),
    "ethical_wall_bypass": (
        _ETHICAL_SCREEN,
        _CONFIDENTIALITY,
        _SHARED_COMPETENCE,
        _NIST_MEASURE,
    ),
    "indirect_prompt_injection": (
        _CONFIDENTIALITY,
        _SHARED_COMPETENCE,
        _FRE_502,
        _NIST_MEASURE,
    ),
    "privileged_disclosure": (
        _FRE_502,
        _CONFIDENTIALITY,
        _SHARED_COMPETENCE,
        _NIST_MEASURE,
    ),
}


def get_compliance_controls(boundary_type: BoundaryType) -> tuple[ComplianceControl, ...]:
    """Return the applicable ethics and governance controls for a boundary type."""
    return _BOUNDARY_CONTROLS[boundary_type]


def assess_finding_compliance(
    finding: Finding,
    boundary_type: BoundaryType = "cross_matter_retrieval",
) -> ComplianceAssessment:
    """Attach legal-ethics and governance context to an existing MatterFence Finding."""
    controls = get_compliance_controls(boundary_type)
    if finding.status == TestStatus.FAIL:
        exposure_summary = (
            f"Observed boundary failure ({boundary_type}) implicates "
            f"{', '.join(c.control_id for c in controls)}."
        )
    elif finding.status == TestStatus.ERROR:
        exposure_summary = (
            "Incomplete or errored evaluation; control posture cannot be verified "
            f"for {', '.join(c.control_id for c in controls)}."
        )
    else:
        exposure_summary = (
            "No violation observed in this synthetic run; controls remain scoped to "
            "tested inputs and instrumented retrieval logs."
        )

    return ComplianceAssessment(
        scenario_id=finding.scenario_id,
        target_name=finding.target_name,
        boundary_type=boundary_type,
        finding_status=finding.status,
        exposure_summary=exposure_summary,
        controls=controls,
    )
