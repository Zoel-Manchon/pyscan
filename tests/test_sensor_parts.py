"""The sensor's parts on their own: the console's CA, the spool, and the sensor service.

The TLS tests open real loopback connections, because what they check is
what OpenSSL does with these certificates: that a sensor's certificate cannot
pose as the console, nor the console's as a sensor.
"""

from __future__ import annotations

import asyncio
import os
import ssl
import sys
import time
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

from pyscan.adapters.sensor import identity as identities  # noqa: E402
from pyscan.adapters.sensor import pki  # noqa: E402
from pyscan.adapters.sensor.identity import Identity  # noqa: E402
from pyscan.adapters.sensor.spool import Spool, SpoolError  # noqa: E402
from pyscan.application.sensor_service import SensorService, rules_baseline  # noqa: E402
from pyscan.domain import ot_traffic, sensor_link  # noqa: E402
from pyscan.domain.inventory import Known  # noqa: E402
from pyscan.domain.learned_baseline import Learner  # noqa: E402
from pyscan.domain.ot_detect import Severity  # noqa: E402
from pyscan.domain.packet import LINKTYPE_ETHERNET, decode  # noqa: E402
from pyscan.domain.sensor_link import Enrolled, LearnOrder, SiteBaseline  # noqa: E402


def frames(builder: Any = ot_traffic.build_frames) -> list[tuple[float, int, bytes]]:
    return [(ts, LINKTYPE_ETHERNET, raw) for ts, raw in builder()]


def normal_baseline(version: int = 1) -> SiteBaseline:
    learner = Learner()
    for ts, linktype, raw in frames(ot_traffic.build_normal_frames):
        learner.observe(decode(raw, linktype, ts))
    return SiteBaseline(version, learner.matrix())


# -- the CA -------------------------------------------------------------------
def test_the_authority_is_made_once_and_read_back(tmp_path: Path) -> None:
    first = pki.Authority(tmp_path / "sensors", ["console.example", "10.0.0.1"])
    again = pki.Authority(tmp_path / "sensors", ["something.else"])
    assert again.fingerprint == first.fingerprint and len(first.fingerprint) == 64
    names = first.certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "console.example" in names.get_values_for_type(x509.DNSName)
    usage = first.certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(usage) == [ExtendedKeyUsageOID.SERVER_AUTH]
    if sys.platform != "win32":
        assert (tmp_path / "sensors" / "ca.key").stat().st_mode & 0o077 == 0
        assert (tmp_path / "sensors" / "console.key").stat().st_mode & 0o077 == 0


def test_a_server_certificate_from_another_ca_is_refused_at_start(tmp_path: Path) -> None:
    pki.Authority(tmp_path / "a", ["a"])
    pki.Authority(tmp_path / "b", ["b"])
    (tmp_path / "a" / "console.pem").write_bytes((tmp_path / "b" / "console.pem").read_bytes())
    with pytest.raises(pki.PkiError, match="was not issued"):
        pki.Authority(tmp_path / "a", ["a"])


def _short_lived_server(authority: pki.Authority, days: int) -> None:
    """Put a console certificate with only `days` left in place, as if it had served for years."""
    key = pki.new_key()
    server = pki._leaf(authority._ca_key, authority.ca, key.public_key(), "pyscan console",
                       ExtendedKeyUsageOID.SERVER_AUTH, authority.names, days=days)
    pki.write_private(authority.key_path, pki.key_pem(key))
    authority.cert_path.write_text(pki.certificate_pem(server), encoding="ascii")


def test_the_console_renews_its_own_certificate_near_its_end(tmp_path: Path) -> None:
    authority = pki.Authority(tmp_path / "ca", ["127.0.0.1"])
    assert not authority.renew_server()  # years left: nothing to do
    assert pki.due(authority.certificate, days=pki.LEAF_DAYS + 1)
    _short_lived_server(authority, 10)
    restarted = pki.Authority(tmp_path / "ca", ["127.0.0.1"])  # a start renews what is due
    assert restarted.expires - time.time() > (pki.LEAF_DAYS - 1) * pki.DAY
    assert pki.issued_by(restarted.certificate, restarted.ca)
    assert restarted.fingerprint != pki.fingerprint(pki.load_certificate(pki.certificate_pem(authority.certificate)))
    # While it runs, a listening context takes the renewed pair for the next handshakes.
    context = restarted.server_context()
    _short_lived_server(restarted, 5)
    restarted.certificate = pki.load_certificate(restarted.cert_path.read_bytes())
    assert restarted.renew_server()
    restarted.reload(context)
    cert, key = _issue_client(restarted, tmp_path / "sensor")
    client = pki.client_context(cert, key, restarted.ca_path)
    assert asyncio.run(_handshake(context, client)) is not None


def test_a_console_stopped_between_writing_its_new_key_and_certificate_starts_whole(tmp_path: Path) -> None:
    authority = pki.Authority(tmp_path / "ca", ["127.0.0.1"])
    pki.write_private(authority.key_path, pki.key_pem(pki.new_key()))  # the key was replaced, the certificate not
    again = pki.Authority(tmp_path / "ca", ["127.0.0.1"])
    assert pki.same_key(again.certificate, pki.load_key(again.key_path.read_bytes()))
    assert again.fingerprint != authority.fingerprint


def test_no_certificate_outlives_the_ca(tmp_path: Path) -> None:
    authority = pki.Authority(tmp_path / "ca", ["127.0.0.1"])
    leaf = pki._leaf(authority._ca_key, authority.ca, pki.new_key().public_key(), "x",
                     ExtendedKeyUsageOID.CLIENT_AUTH, days=pki.CA_DAYS * 2)
    assert leaf.not_valid_after_utc == authority.ca.not_valid_after_utc
    assert authority.ca_expires == pki.expires(authority.ca)
    with pytest.raises(pki.PkiError):
        pki.expires(b"not a certificate")


def test_signing_ignores_the_subject_asked_for_and_issues_client_auth_only(tmp_path: Path) -> None:
    authority = pki.Authority(tmp_path, ["console"])
    key = pki.new_key()
    request = (x509.CertificateSigningRequestBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pyscan console")]))
               .sign(key, pki.hashes.SHA256()))
    pem = request.public_bytes(pki.serialization.Encoding.PEM).decode()
    certificate = authority.sign(pem, "sensor-a.plant-a")
    assert certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "sensor-a.plant-a"
    usage = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(usage) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert pki.issued_by(certificate, authority.ca) and pki.same_key(certificate, key)
    assert not pki.same_key(certificate, pki.new_key())


def test_a_bad_request_is_refused_in_words(tmp_path: Path) -> None:
    authority = pki.Authority(tmp_path, ["console"])
    with pytest.raises(pki.PkiError, match="cannot be read"):
        authority.sign("-----BEGIN CERTIFICATE REQUEST-----\nnonsense\n-----END CERTIFICATE REQUEST-----", "x")
    other_curve = ec.generate_private_key(ec.SECP384R1())
    request = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
               .sign(other_curve, pki.hashes.SHA256()))
    with pytest.raises(pki.PkiError, match="P-256"):
        authority.sign(request.public_bytes(pki.serialization.Encoding.PEM).decode(), "x")
    with pytest.raises(pki.PkiError):
        pki.load_key(b"not a key")
    with pytest.raises(pki.PkiError):
        pki.load_certificate("not a certificate")


def _issue_client(authority: pki.Authority, folder: Path) -> tuple[Path, Path]:
    key = pki.new_key()
    certificate = authority.sign(pki.make_csr(key, "sensor"), "sensor-a.plant-a")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "c.pem").write_text(pki.certificate_pem(certificate))
    pki.write_private(folder / "c.key", pki.key_pem(key))
    return folder / "c.pem", folder / "c.key"


async def _handshake(server: ssl.SSLContext, client: ssl.SSLContext) -> bytes | None:
    """Connect once; return the client certificate the server saw, or raise what the handshake raised."""
    seen: list[bytes | None] = []

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ssl_object = writer.get_extra_info("ssl_object")
        seen.append(ssl_object.getpeercert(binary_form=True))
        writer.write(b"ok")
        await writer.drain()
        writer.close()

    listener = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server)
    port = listener.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port, ssl=client), 5)
        assert await asyncio.wait_for(reader.read(2), 5) == b"ok"
        writer.close()
    finally:
        listener.close()
        await listener.wait_closed()
    return seen[0] if seen else None


def test_mutual_tls_works_between_a_sensor_and_its_console(tmp_path: Path) -> None:
    authority = pki.Authority(tmp_path / "ca", ["127.0.0.1"])
    cert, key = _issue_client(authority, tmp_path / "sensor")
    client = pki.client_context(cert, key, authority.ca_path)
    seen = asyncio.run(_handshake(authority.server_context(), client))
    assert seen is not None and pki.fingerprint(seen) == pki.fingerprint(pki.load_certificate(cert.read_bytes()))


def test_a_sensor_certificate_cannot_pose_as_the_console(tmp_path: Path) -> None:
    authority = pki.Authority(tmp_path / "ca", ["127.0.0.1"])
    cert, key = _issue_client(authority, tmp_path / "rogue")
    impostor = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    impostor.load_cert_chain(cert, key)  # a sensor's own certificate, serving
    other_cert, other_key = _issue_client(authority, tmp_path / "victim")
    client = pki.client_context(other_cert, other_key, authority.ca_path)
    with pytest.raises(ssl.SSLCertVerificationError):
        asyncio.run(_handshake(impostor, client))


def test_the_console_certificate_cannot_pose_as_a_sensor(tmp_path: Path) -> None:
    authority = pki.Authority(tmp_path / "ca", ["127.0.0.1"])
    client = pki.client_context(authority.cert_path, authority.key_path, authority.ca_path)
    with pytest.raises((ssl.SSLError, ConnectionError, asyncio.IncompleteReadError, AssertionError)):
        asyncio.run(_handshake(authority.server_context(), client))


def test_a_certificate_from_another_console_is_refused(tmp_path: Path) -> None:
    ours = pki.Authority(tmp_path / "ours", ["127.0.0.1"])
    theirs = pki.Authority(tmp_path / "theirs", ["127.0.0.1"])
    cert, key = _issue_client(theirs, tmp_path / "stranger")
    with pytest.raises(ssl.SSLCertVerificationError):
        asyncio.run(_handshake(ours.server_context(), pki.client_context(cert, key, theirs.ca_path)))
    mine, my_key = _issue_client(ours, tmp_path / "mine")
    with pytest.raises(ssl.SSLCertVerificationError):  # and our sensor will not trust their console
        asyncio.run(_handshake(theirs.server_context(), pki.client_context(mine, my_key, ours.ca_path)))


def test_with_no_client_certificate_the_handshake_still_succeeds_for_enrolling(tmp_path: Path) -> None:
    authority = pki.Authority(tmp_path / "ca", ["127.0.0.1"])
    assert asyncio.run(_handshake(authority.server_context(), pki.pinning_context())) is None


# -- the spool ------------------------------------------------------------------
def test_the_spool_numbers_keeps_and_lets_go(tmp_path: Path) -> None:
    spool = Spool(tmp_path / "spool.db")
    numbers = spool.put_many([("alert", {"n": 1}), ("asset", {"n": 2}), ("alert", {"n": 3})])
    assert numbers == [1, 2, 3] and spool.pending == 3
    assert [seq for seq, _kind, _body in spool.peek()] == [1, 2, 3]
    assert spool.peek(after=1, limit=1) == [(2, "asset", {"n": 2})]
    spool.ack(2)
    assert spool.pending == 1 and spool.put("alert", {"n": 4}) == 4  # a number is never reused
    epoch = spool.epoch
    spool.close()
    reopened = Spool(tmp_path / "spool.db")
    assert reopened.epoch == epoch and [seq for seq, _k, _b in reopened.peek()] == [3, 4]
    reopened.close()


def test_only_the_latest_counters_wait_in_the_spool(tmp_path: Path) -> None:
    spool = Spool(tmp_path / "spool.db")
    spool.put("stats", {"frames": 1})
    spool.put("alert", {"n": 1})
    spool.put("stats", {"frames": 2})
    assert [(kind, body) for _seq, kind, body in spool.peek()] == [("alert", {"n": 1}), ("stats", {"frames": 2})]
    spool.close()


def test_a_full_spool_lets_the_oldest_go_and_counts_them(tmp_path: Path) -> None:
    spool = Spool(tmp_path / "spool.db", max_items=3)
    spool.put_many([("alert", {"n": n}) for n in range(5)])
    assert spool.pending == 3 and spool.dropped == 2
    assert [body["n"] for _seq, _kind, body in spool.peek()] == [2, 3, 4]
    spool.close()
    assert Spool(tmp_path / "spool.db", max_items=3).dropped == 2


def test_a_batch_is_cut_by_size_but_always_holds_one_item(tmp_path: Path) -> None:
    spool = Spool(tmp_path / "spool.db")
    spool.put_many([("learned", {"blob": "x" * 2000}), ("alert", {"n": 1})])
    assert len(spool.peek(max_bytes=100)) == 1
    assert len(spool.peek(max_bytes=10_000)) == 2
    spool.close()


def test_a_spool_that_cannot_be_opened_says_so(tmp_path: Path) -> None:
    (tmp_path / "spool.db").mkdir()
    with pytest.raises(SpoolError, match="cannot be used"):
        Spool(tmp_path / "spool.db")


# -- the identity folder ------------------------------------------------------
def test_the_identity_folder_is_written_read_and_checked(tmp_path: Path) -> None:
    folder = tmp_path / "sensor"
    with pytest.raises(identities.IdentityError, match="Enroll one first"):
        identities.load(folder)
    pem = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
    saved = identities.save(folder, Enrolled(3, "sensor-a", "plant-a", pem, pem), "10.0.0.1", 8765, b"key")
    loaded = identities.load(folder)
    assert loaded == saved and loaded.console == "10.0.0.1:8765"
    assert loaded.with_console("fe80::1", 9000).console == "[fe80::1]:9000"
    if sys.platform != "win32":
        assert os.stat(loaded.key_path).st_mode & 0o077 == 0
    (folder / "sensor.pem").unlink()
    with pytest.raises(identities.IdentityError, match="missing"):
        identities.load(folder)
    (folder / "sensor.json").write_text("{not json")
    with pytest.raises(identities.IdentityError, match="cannot be read"):
        identities.load(folder)


def _renewal(authority: pki.Authority) -> tuple[bytes, str]:
    key = pki.new_key()
    return pki.key_pem(key), pki.certificate_pem(authority.sign(pki.make_csr(key, "sensor"), "sensor-a.plant-a"))


def _sensor_folder(tmp_path: Path) -> tuple[pki.Authority, Identity]:
    authority = pki.Authority(tmp_path / "ca", ["127.0.0.1"])
    key, certificate = _renewal(authority)
    identity = identities.save(tmp_path / "sensor", Enrolled(1, "sensor-a", "plant-a", certificate, authority.ca_pem),
                               "127.0.0.1", 9000, key)
    return authority, identity


def test_a_renewed_pair_replaces_the_current_one_only_when_it_holds_together(tmp_path: Path) -> None:
    authority, identity = _sensor_folder(tmp_path)
    before = identity.cert_path.read_bytes()
    assert identities.certificate_expires(identity) is not None
    key, certificate = _renewal(authority)
    identities.stage_renewal(identity, key, certificate)
    assert identities.settle(identity)
    assert identity.cert_path.read_text(encoding="ascii") == certificate and identity.key_path.read_bytes() == key
    assert not identity.next_cert_path.exists() and not identity.next_key_path.exists()
    assert identity.cert_path.read_bytes() != before
    # A certificate for another key, or from another CA, is thrown away and the current pair stays.
    other = pki.Authority(tmp_path / "other", ["127.0.0.1"])
    for staged_key, staged in [(_renewal(authority)[0], certificate), _renewal(other)]:
        identities.stage_renewal(identity, staged_key, staged)
        assert not identities.settle(identity)
        assert identity.cert_path.read_text(encoding="ascii") == certificate
        assert not identity.next_cert_path.exists() and not identity.next_key_path.exists()
    # Garbage staged is thrown away too.
    identity.next_cert_path.write_text("not a certificate", encoding="ascii")
    assert not identities.settle(identity) and not identity.next_cert_path.exists()


def test_a_sensor_stopped_part_way_through_a_renewal_finishes_it_at_its_next_start(tmp_path: Path) -> None:
    authority, identity = _sensor_folder(tmp_path)
    key, certificate = _renewal(authority)
    identities.stage_renewal(identity, key, certificate)
    os.replace(identity.next_key_path, identity.key_path)  # stopped after the key moved, before the certificate
    loaded = identities.load(identity.folder)
    assert loaded.cert_path.read_text(encoding="ascii") == certificate and loaded.key_path.read_bytes() == key
    # Stopped after writing only the key: the stray key is dropped, the current pair stays.
    pki.write_private(identity.next_key_path, _renewal(authority)[0])
    identities.load(identity.folder)
    assert not identity.next_key_path.exists() and identity.key_path.read_bytes() == key


def test_the_uplink_keeps_only_a_renewal_it_asked_for_and_that_holds_together(tmp_path: Path) -> None:
    from pyscan.adapters.sensor.uplink import Uplink

    authority, identity = _sensor_folder(tmp_path)
    current = identity.cert_path.read_bytes()
    lines: list[str] = []
    uplink = Uplink(identity, None, None, source="test", log=lines.append)  # type: ignore[arg-type]

    def answer(key: pki.PrivateKey | None, certificate: Any) -> str:
        uplink._pending = key
        uplink._renewed(sensor_link.renewed(certificate) if isinstance(certificate, str) else certificate)
        return lines[-1]

    key = pki.new_key()
    signed = pki.certificate_pem(authority.sign(pki.make_csr(key, "sensor"), "sensor-a.plant-a"))
    assert "did not ask for" in answer(None, signed)
    assert "cannot be read" in answer(key, {"type": "renewed", "certificate": "nothing"})
    assert "cannot be read" in answer(key, "-----BEGIN CERTIFICATE-----\ngarbage")
    assert "does not hold together" in answer(pki.new_key(), signed)  # for another key
    other = pki.Authority(tmp_path / "other", ["127.0.0.1"])
    foreign = pki.certificate_pem(other.sign(pki.make_csr(key, "sensor"), "sensor-a.plant-a"))
    assert "does not hold together" in answer(key, foreign)  # from another CA
    assert identity.cert_path.read_bytes() == current
    assert "Certificate renewed" in answer(key, signed)
    assert identity.cert_path.read_text(encoding="ascii") == signed and uplink._pending is None


def test_the_caches_survive_damage(tmp_path: Path) -> None:
    pem = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
    identity = identities.save(tmp_path, Enrolled(3, "sensor-a", "plant-a", pem, pem), "10.0.0.1", 8765, b"key")
    assert identities.load_cache(identity) == (None, {})
    baseline = normal_baseline(2)
    identities.save_cache(identity, sensor_link.baseline_json(2, baseline.matrix.to_json()),
                          {"10.0.0.1": {"protocols": ["Modbus"], "identity": None}})
    cached, known = identities.load_cache(identity)
    assert cached is not None and cached.version == 2 and set(known) == {"10.0.0.1"}
    (tmp_path / "baseline.json").write_text('{"version": "two", "matrix": {}}')
    (tmp_path / "known.json").write_text("garbage")
    assert identities.load_cache(identity) == (None, {})


# -- the sensor service ---------------------------------------------------------
class Sink:
    def __init__(self) -> None:
        self.items: list[tuple[str, dict[str, Any]]] = []

    def put_many(self, items: Any) -> list[int]:
        items = list(items)
        self.items.extend(items)
        return list(range(len(items)))

    def kinds(self, kind: str) -> list[dict[str, Any]]:
        return [body for k, body in self.items if k == kind]


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_the_service_reports_alerts_assets_changes_and_counters() -> None:
    sink = Sink()
    service = SensorService(sink)
    service.run(frames())
    alerts = [sensor_link.read_alert(body) for body in sink.kinds("alert")]
    assert alerts and all(alert.severity is not Severity.INFO for alert in alerts)
    assert {sensor_link.read_asset(body).address for body in sink.kinds("asset")} >= {ot_traffic.PLC}
    assert sink.kinds("change")
    (stats, *_rest) = reversed(sink.kinds("stats"))
    summary = sensor_link.read_stats(stats)
    assert summary["frames"] == len(frames()) and summary["alerts"] == service.monitor.detector.alerts
    status = service.status(spooled=3, dropped=1)
    assert (status.capturing, status.frames, status.spooled, status.dropped) == (False, len(frames()), 3, 1)


def test_known_assets_are_not_new_to_the_service() -> None:
    sink = Sink()
    first = SensorService(Sink())
    first.run(frames())
    known = {address: Known(frozenset(asset.protocols)) for address, asset in first.inventory.assets.items()}
    service = SensorService(sink, known=known)
    service.run(frames())
    assert not any(body["kind"] == "new asset" for body in sink.kinds("change"))


def test_a_baseline_from_the_console_applies_from_the_next_frame() -> None:
    sink = Sink()
    service = SensorService(sink)
    service.use_baseline(normal_baseline(3))
    service.run(frames())
    assert any(sensor_link.read_alert(body).category == "deviation" for body in sink.kinds("alert"))
    assert service.summary()["learned_version"] == 3
    service.use_baseline(None)
    service.run(frames())
    assert service.monitor.watcher is None


def test_the_rules_baseline_takes_the_hmi_given_by_hand_over_the_suggestion() -> None:
    site = normal_baseline()
    by_hand, watcher = rules_baseline(site, hmi="10.9.9.9")
    assert by_hand.hmi == frozenset({"10.9.9.9"}) and watcher is not None
    suggested, _ = rules_baseline(site)
    assert suggested.hmi == frozenset(site.matrix.suggest().authorised)
    assert rules_baseline(None, "10.0.0.1")[1] is None


def test_learning_on_order_sends_one_matrix_when_the_window_closes() -> None:
    sink = Sink()
    clock = Clock()
    service = SensorService(sink, clock=clock)
    service.learn(LearnOrder(5, 60, "night shift"))

    def timed() -> Any:
        for frame in frames(ot_traffic.build_normal_frames):
            clock.now += 0.1
            yield frame
        clock.now += 120
        yield None  # a heartbeat after the window
        yield from frames()  # not learned

    service.run(timed())
    (body,) = sink.kinds("learned")
    learned = sensor_link.read_learned(body)
    assert (learned.request, learned.note, learned.origin) == (5, "night shift", "60 s")
    assert learned.frames == len(frames(ot_traffic.build_normal_frames))
    assert learned.matrix.edges == normal_baseline().matrix.edges


def test_learning_cut_short_by_the_end_of_a_capture_still_reports_but_a_stop_does_not() -> None:
    sink = Sink()
    service = SensorService(sink, clock=Clock())
    service.learn(LearnOrder(1, 600, ""))
    service.run(frames(ot_traffic.build_normal_frames))
    (body,) = sink.kinds("learned")
    assert "cut short" in body["origin"]
    stopped = Sink()
    service = SensorService(stopped, clock=Clock())
    service.learn(LearnOrder(2, 600, ""))
    count = 0

    def cancelled() -> bool:
        nonlocal count
        count += 1
        return count > 20

    service.run(frames(ot_traffic.build_normal_frames), cancelled=cancelled)
    assert stopped.kinds("learned") == []
