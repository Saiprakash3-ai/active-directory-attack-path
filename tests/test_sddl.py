"""Tests for the SDDL parser and the dangerous-access-control analysis.

The GUIDs used here are the schemaIDGUIDs published by Microsoft in MS-ADA2
and MS-ADA3 and mirrored by the Impacket ``msada_guids`` reference.
"""

from __future__ import annotations

import pytest

from adap.exploit.sddl import SddlError, analyze_sddl, parse_sddl

DCSYNC_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
DCSYNC_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
DCSYNC_FILTERED_SET = "89e95b76-444d-4c62-991a-0facbeda640c"
SHADOW_CREDENTIALS = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
SPN = "f3a64788-5306-11d1-a9c5-0000f80367c1"
DELEGATION = "800d94d7-b7a1-42a1-b14d-7cae1423d07f"
ACCOUNT_RESTRICTIONS = "4c164200-20c0-11d0-a768-00aa006e0529"

DCSYNC_DESCRIPTOR = (
    "O:BAG:BAD:PAI(A;;FA;;;BA)(A;;FA;;;SY)"
    f"(A;;FA;{DCSYNC_GET_CHANGES};;S-1-5-21-1-2-3-1002)"
)

SHADOW_CREDENTIALS_DESCRIPTOR = (
    "O:BAG:BAD:PAI(A;;FA;;;BA)"
    f"(A;;FA;{SHADOW_CREDENTIALS};;S-1-5-21-1-2-3-1003)"
)

SPN_DESCRIPTOR = (
    "O:BAG:BAD:PAI(A;;FA;;;BA)"
    f"(A;;FA;{SPN};;S-1-5-21-1-2-3-1004)"
)

DELEGATION_DESCRIPTOR = (
    "O:BAG:BAD:PAI(A;;FA;;;BA)"
    f"(A;;FA;{DELEGATION};;S-1-5-21-1-2-3-1005)"
)

PREAUTH_DESCRIPTOR = (
    "O:BAG:BAD:PAI(A;;FA;;;BA)"
    f"(A;;FA;{ACCOUNT_RESTRICTIONS};;S-1-5-21-1-2-3-1006)"
)


def test_parse_extracts_the_owner_and_group() -> None:
    parsed = parse_sddl(DCSYNC_DESCRIPTOR)
    assert parsed.owner
    assert parsed.group


def test_parse_counts_the_aces() -> None:
    parsed = parse_sddl(DCSYNC_DESCRIPTOR)
    assert len(parsed.dacl) == 3


@pytest.mark.parametrize(
    "guid",
    [DCSYNC_GET_CHANGES, DCSYNC_GET_CHANGES_ALL, DCSYNC_FILTERED_SET],
)
def test_dcsync_rights_are_flagged(guid: str) -> None:
    descriptor = f"O:BAG:BAD:PAI(A;;FA;{guid};;S-1-5-21-1-2-3-1002)"
    findings = analyze_sddl(descriptor)
    identifiers = {finding.finding_id for finding in findings}
    assert "dcsync-rights" in identifiers


def test_shadow_credentials_rights_are_flagged() -> None:
    findings = analyze_sddl(SHADOW_CREDENTIALS_DESCRIPTOR)
    identifiers = {finding.finding_id for finding in findings}
    assert "shadow-credentials" in identifiers


def test_spn_write_is_flagged() -> None:
    findings = analyze_sddl(SPN_DESCRIPTOR)
    identifiers = {finding.finding_id for finding in findings}
    assert "spn-write" in identifiers


def test_delegation_write_is_flagged() -> None:
    findings = analyze_sddl(DELEGATION_DESCRIPTOR)
    identifiers = {finding.finding_id for finding in findings}
    assert "delegation-write" in identifiers


def test_preauth_clear_is_flagged() -> None:
    findings = analyze_sddl(PREAUTH_DESCRIPTOR)
    identifiers = {finding.finding_id for finding in findings}
    assert "preauth-clear" in identifiers


def test_a_descriptor_with_only_administrator_full_control_has_no_high_findings() -> None:
    findings = analyze_sddl("O:BAG:BAD:PAI(A;;FA;;;BA)")
    assert [finding for finding in findings if finding.severity in {"critical", "high"}] == []


def test_full_control_for_an_unprivileged_principal_is_critical() -> None:
    findings = analyze_sddl("O:BAG:BAD:PAI(A;;FA;;;S-1-5-21-1-2-3-1099)")
    dacl = [finding for finding in findings if finding.finding_id == "dacl-control"]
    assert dacl
    assert dacl[0].severity == "critical"


def test_findings_carry_a_remediation() -> None:
    findings = analyze_sddl(DCSYNC_DESCRIPTOR)
    assert findings
    assert all(finding.remediation for finding in findings)


def test_findings_carry_an_attack_technique() -> None:
    findings = analyze_sddl(DCSYNC_DESCRIPTOR)
    assert all(finding.technique for finding in findings)


def test_findings_serialise() -> None:
    findings = analyze_sddl(DCSYNC_DESCRIPTOR)
    payload = findings[0].to_dict()
    assert "finding_id" in payload
    assert "severity" in payload


@pytest.mark.parametrize(
    "descriptor",
    [
        "",
        "not-a-descriptor",
    ],
)
def test_malformed_descriptors_are_rejected(descriptor: str) -> None:
    with pytest.raises(SddlError):
        parse_sddl(descriptor)


def test_an_empty_dacl_is_valid() -> None:
    parsed = parse_sddl("O:BAG:BAD:")
    assert not parsed.dacl
