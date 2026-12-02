"""Kerberos message encoding, parsing and roasting tests."""

from __future__ import annotations

import datetime as dt

import pytest
from tests import vectors

from adap.exploit import kerberos as kb

TILL = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.UTC)
REALM = "LAB.LOCAL"
CLIENT = kb.Principal(kb.NAME_TYPE_PRINCIPAL, ("alice",))
KRB5_SPN = kb.Principal(kb.NAME_TYPE_SRV_INST, ("krbtgt", "LAB.LOCAL"))
HTTP_SPN = kb.Principal(kb.NAME_TYPE_SRV_INST, ("http", "web01.lab.local"))


def test_as_req_matches_the_reference_encoding() -> None:
    built = kb.build_as_req(
        CLIENT,
        REALM,
        KRB5_SPN,
        TILL,
        0x11223344,
        etypes=(18, 17, 23),
        kdc_options=kb.KDC_OPT_FORWARDABLE | kb.KDC_OPT_RENEWABLE,
    )
    assert built.hex() == vectors.AS_REQ


def test_tgs_req_matches_the_reference_encoding() -> None:
    built = kb.build_tgs_req(
        CLIENT,
        REALM,
        HTTP_SPN,
        TILL,
        0x55667788,
        etypes=(18, 17, 23),
        kdc_options=(
            kb.KDC_OPT_FORWARDABLE
            | kb.KDC_OPT_RENEWABLE
            | kb.KDC_OPT_CANONICALIZE
            | kb.KDC_OPT_RENEWABLE_OK
        ),
    )
    assert built.hex() == vectors.TGS_REQ


def test_pa_for_user_matches_the_reference_encoding() -> None:
    built = kb.encode_pa_for_user(
        kb.Principal(kb.NAME_TYPE_PRINCIPAL, ("svc_backup",)),
        REALM,
        b"\x00" * 16,
        cksumtype=16,
        checksum=b"\x01" * 16,
    )
    assert built.hex() == vectors.PA_FOR_USER


def test_ticket_matches_the_reference_encoding() -> None:
    built = kb.Ticket(
        realm=REALM,
        sname=HTTP_SPN,
        enc_part=kb.EncryptedData(etype=23, cipher=b"\xAA" * 32, kvno=3),
    ).to_bytes()
    assert built.hex() == vectors.TICKET


def test_application_tags() -> None:
    assert kb.APP_TICKET == 1
    assert kb.APP_AS_REQ == 10
    assert kb.APP_AS_REP == 11
    assert kb.APP_TGS_REQ == 12
    assert kb.APP_KRB_ERROR == 30


def test_as_req_starts_with_the_application_tag() -> None:
    built = kb.build_as_req(CLIENT, REALM, KRB5_SPN, TILL, 1)
    assert built[0] == 0x6A


def test_tgs_req_starts_with_the_application_tag() -> None:
    built = kb.build_tgs_req(CLIENT, REALM, HTTP_SPN, TILL, 1)
    assert built[0] == 0x6C


def test_kdc_rep_parses_the_reference_encoding() -> None:
    rep = kb.parse_kdc_rep(bytes.fromhex(vectors.KDC_REP))
    assert rep.msg_type == kb.MSG_TYPE_AS_REP
    assert rep.crealm == REALM
    assert rep.client_name == "alice"
    assert rep.ticket.realm == REALM
    assert rep.ticket.enc_part.etype == 18
    assert rep.ticket.enc_part.kvno == 2
    assert rep.enc_part.cipher == b"\xCC" * 64


def test_ticket_parses_the_reference_encoding() -> None:
    ticket = kb.parse_ticket(bytes.fromhex(vectors.TICKET))
    assert ticket.realm == REALM
    assert ticket.sname.components == ("http", "web01.lab.local")
    assert ticket.enc_part.etype == 23
    assert ticket.enc_part.kvno == 3


def test_krb_error_parses_the_reference_encoding() -> None:
    error = kb.parse_krb_error(bytes.fromhex(vectors.KRB_ERROR))
    assert error.error_code == 25
    assert error.realm == REALM
    assert error.e_text == "Preauthentication required"


def test_kdc_req_round_trip() -> None:
    built = kb.build_as_req(CLIENT, REALM, KRB5_SPN, TILL, 0x11223344, etypes=(18, 17, 23))
    parsed = kb.parse_kdc_req(built)
    assert parsed.msg_type == kb.MSG_TYPE_AS_REQ
    assert parsed.body.cname is not None
    assert parsed.body.cname.components == ("alice",)
    assert parsed.body.realm == REALM
    assert parsed.body.nonce == 0x11223344
    assert parsed.body.etypes == (18, 17, 23)


def test_pa_for_user_round_trip() -> None:
    built = kb.encode_pa_for_user(
        kb.Principal(kb.NAME_TYPE_PRINCIPAL, ("svc_backup",)),
        REALM,
        b"\x00" * 16,
        cksumtype=16,
        checksum=b"\x01" * 16,
    )
    user, realm, cksumtype, checksum = kb.parse_pa_for_user(built)
    assert user.components == ("svc_backup",)
    assert realm == REALM
    assert cksumtype == 16
    assert checksum == b"\x01" * 16


def test_der_integer_uses_the_shortest_encoding() -> None:
    assert kb.der_integer(0).hex() == "020100"
    assert kb.der_integer(127).hex() == "02017f"
    assert kb.der_integer(128).hex() == "02020080"
    assert kb.der_integer(-138).hex() == "0202ff76"
    assert kb.der_integer(0xFFFFFF76).hex() == "020500ffffff76"


def test_checksum_type_uses_a_minimal_negative_integer() -> None:
    encoded = kb.Checksum(kb.CKSUM_HMAC_MD5, b"\x01" * 16).to_bytes()
    assert "0202ff76" in encoded.hex()


def test_principal_name_uses_general_strings() -> None:
    encoded = CLIENT.to_bytes()
    assert "1b05616c696365" in encoded.hex()


def test_s4u2self_checksum_is_stable() -> None:
    session_key = b"\x10" * 16
    first = kb.s4u2self_checksum(session_key, CLIENT, REALM)
    second = kb.s4u2self_checksum(session_key, CLIENT, REALM)
    assert first == second
    assert len(first) == 16
    other = kb.s4u2self_checksum(session_key, kb.Principal(kb.NAME_TYPE_PRINCIPAL, ("bob",)), REALM)
    assert first != other


def test_hashcat_modes() -> None:
    assert kb.HASHCAT_MODES[23] == 13100
    assert kb.HASHCAT_MODES[17] == 19600
    assert kb.HASHCAT_MODES[18] == 19700
    assert kb.HASHCAT_ASREP_MODES[23] == 18200
    assert kb.HASHCAT_ASREP_MODES[17] == 32100
    assert kb.HASHCAT_ASREP_MODES[18] == 32200


def test_roast_export_formats_for_a_ticket() -> None:
    ticket = kb.parse_ticket(bytes.fromhex(vectors.TICKET))
    rep = kb.KdcRep(
        msg_type=kb.MSG_TYPE_TGS_REP,
        crealm=REALM,
        cname=CLIENT,
        ticket=ticket,
        enc_part=kb.EncryptedData(etype=18, cipher=b"\x00" * 48),
    )
    export = kb.roast_export(rep, spn="http/web01.lab.local", service_account="svc_web")
    assert export.kind == "tgs"
    assert export.username == "svc_web"
    assert export.hashcat.startswith("$krb5tgs$23$*svc_web$LAB.LOCAL$http/web01.lab.local*")
    assert export.mode == 13100


def test_roast_export_formats_for_an_as_rep() -> None:
    rep = kb.parse_kdc_rep(bytes.fromhex(vectors.KDC_REP))
    export = kb.roast_export(rep, service_account="alice")
    assert export.kind == "asrep"
    assert export.username == "alice"
    assert export.hashcat.startswith("$krb5asrep$18$alice$LAB.LOCAL$")
    assert export.mode == 32200


def test_roast_export_encodes_the_spn_colon_as_a_tilde() -> None:
    ticket = kb.parse_ticket(bytes.fromhex(vectors.TICKET))
    rep = kb.KdcRep(
        msg_type=kb.MSG_TYPE_TGS_REP,
        crealm=REALM,
        cname=CLIENT,
        ticket=ticket,
        enc_part=kb.EncryptedData(etype=18, cipher=b"\x00" * 48),
    )
    export = kb.roast_export(rep, spn="http/web01:8443", service_account="svc_web")
    assert "~" in export.hashcat
    assert ":" not in export.hashcat.split("$")[5]


def test_verify_roast_password_rejects_the_wrong_password() -> None:
    rep = kb.KdcRep(
        msg_type=kb.MSG_TYPE_AS_REP,
        crealm=REALM,
        cname=CLIENT,
        ticket=kb.Ticket(
            realm=REALM,
            sname=KRB5_SPN,
            enc_part=kb.EncryptedData(etype=18, cipher=b"\x00" * 48),
        ),
        enc_part=kb.EncryptedData(etype=18, cipher=b"\x00" * 48),
    )
    export = kb.roast_export(rep, service_account="alice")
    assert kb.verify_roast_password(export, "WrongPassw0rd!", account="alice") is False


def test_krb_error_codes_cover_the_common_failures() -> None:
    assert kb.KRB_ERROR_CODES[25] == "KDC_ERR_PREAUTH_REQUIRED"
    assert kb.KRB_ERROR_CODES[24] == "KDC_ERR_PREAUTH_FAILED"
    assert kb.KRB_ERROR_CODES[6] == "KDC_ERR_C_PRINCIPAL_UNKNOWN"


def test_pa_enc_timestamp_round_trip() -> None:
    from adap.exploit.krb_crypto import decrypt, string_to_key

    key = string_to_key(18, "Password123!", "LAB.LOCALalice")
    stamp = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.UTC)
    pa = kb.build_pa_enc_timestamp(18, key, stamp, 1234)
    assert pa.padata_type == kb.PA_ENC_TIMESTAMP
    encrypted = kb.parse_encrypted_data(pa.padata_value)
    plain = decrypt(encrypted.etype, key, kb.KEY_USAGE_PREAUTH_DATA, encrypted.cipher)
    parsed, microseconds = kb.parse_pa_enc_timestamp(plain)
    assert parsed == stamp
    assert microseconds == 1234


@pytest.mark.parametrize("etype", [18, 17, 23])
def test_as_req_carries_the_requested_etypes(etype: int) -> None:
    built = kb.build_as_req(CLIENT, REALM, KRB5_SPN, TILL, 1, etypes=(etype,))
    parsed = kb.parse_kdc_req(built)
    assert parsed.body.etypes == (etype,)
