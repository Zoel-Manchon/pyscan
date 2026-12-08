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
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

from pyscan.adapters.sensor import identity as identities  # noqa: E402
from pyscan.adapters.sensor import pki  # noqa: E402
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
