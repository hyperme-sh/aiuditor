"""Scheduled TEST only. All listeners belong to the disposable loopback peer."""

import asyncio
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
import secrets
import ssl
from uuid import uuid4

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from controlplane_events.envelope import ControlPlaneEventEnvelope
from controlplane_events.outbox import enqueue, relay_batch
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import httpx
import pytest
from sqlalchemy import create_engine, text
import trustme

from aiuditor_service.domain.models import Approval, ApprovalPolicy, ContractViolation
from aiuditor_service.outbound import (
    APPROVAL_RESOLVED_V1, CONTRACT_VIOLATED_V1, POLICY_CREATED_V1,
    QUEUE, Enrollment, authenticate, run_once, transport,
)
from machine_postgres import provision_owner
from test_schema_startup_postgres import isolated_owner_db

HOST = "127.0.0.1"


class Peer:
    """An authenticated inbox. Each operation commits its effect once."""

    def __init__(self, engine, grant):
        self.engine = engine
        self.grant = grant
        self.protocols = []
        self.interrupt = False

    def accept(self, protocol, authorization, body):
        self.protocols.append(protocol)
        try:
            notice = authenticate(self.grant, authorization, body)
        except PermissionError:
            return 403
        params = dict(tenant=notice.tenant, instance=notice.instance,
                      operation=notice.operation, subject=notice.subject, kind=notice.kind, outcome=notice.outcome,
                      purpose=notice.purpose)
        with self.engine.begin() as db:
            inserted = db.scalar(text("""
                INSERT INTO test_peer_inbox VALUES
                (:tenant, :instance, :operation, :subject, :kind, :outcome, :purpose)
                ON CONFLICT DO NOTHING RETURNING operation
            """), params)
            if inserted is None:
                prior = db.execute(text("""
                    SELECT subject, kind, outcome FROM test_peer_inbox
                    WHERE tenant=:tenant AND instance=:instance AND operation=:operation
                """), params).one()
                if tuple(prior) != (notice.subject, notice.kind, notice.outcome):
                    return 409
            elif notice.purpose == "enforcement":
                db.execute(text("INSERT INTO test_effect VALUES (:operation)"), params)
        return 204

    async def tcp(self, reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            line, *fields = head.decode().strip().split("\r\n")
            assert line == f"POST {transport.PATH} HTTP/1.1"
            headers = {k.lower(): v for k, v in (f.split(": ", 1) for f in fields)}
            body = await reader.readexactly(int(headers["content-length"]))
            status = self.accept("tcp", headers["authorization"], body)
            if self.interrupt:
                return
            writer.write((
                f"HTTP/1.1 {status} Result\r\nContent-Length: 0\r\n"
                "Connection: close\r\n\r\n"
            ).encode())
            await writer.drain()
        finally:
            writer.close()

    def protocol(self, *args, **kwargs):
        return TestPeerProtocol(self, *args, **kwargs)


class TestPeerProtocol(QuicConnectionProtocol):
    __test__ = False

    def __init__(self, peer, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.peer = peer
        self.http = H3Connection(self._quic)
        self.body = bytearray()

    def quic_event_received(self, event):
        for item in self.http.handle_event(event):
            if isinstance(item, HeadersReceived):
                headers = dict(item.headers)
                assert headers[b":method"] == b"POST"
                assert headers[b":path"] == transport.PATH.encode()
                self.authorization = headers[b"authorization"].decode()
            elif isinstance(item, DataReceived):
                self.body.extend(item.data)
                if item.stream_ended:
                    status = self.peer.accept("udp", self.authorization, bytes(self.body))
                    self.http.send_headers(item.stream_id, [
                        (b":status", str(status).encode()),
                    ], end_stream=True)
                    self.transmit()


@pytest.fixture
def owner(isolated_owner_db):
    provision_owner(isolated_owner_db)
    engine = create_engine(isolated_owner_db)
    try:
        with engine.begin() as db:
            db.execute(text(QUEUE))
            db.execute(text("""CREATE TABLE test_peer_inbox (
                tenant uuid, instance uuid, operation uuid, subject uuid,
                kind text, outcome text, purpose text,
                PRIMARY KEY (tenant, instance, operation))"""))
            db.execute(text("CREATE TABLE test_effect (operation uuid)"))
        yield engine
    finally:
        engine.dispose()


def seed(engine, tenant, kind):
    now = datetime.now(UTC)
    common = dict(id=uuid4(), tenant_id=tenant, created_at=now)
    if kind == APPROVAL_RESOLVED_V1:
        row = Approval(**common, purpose="chat", who="fixture", why="tool", status="denied",
                       decision="deny", resolved_by="fixture", expires_at=now + timedelta(minutes=1))
    elif kind == CONTRACT_VIOLATED_V1:
        row = ContractViolation(**common, contract_id=uuid4(), kind="term", action="stop")
    else:
        row = ApprovalPolicy(**common, purpose="chat", disposition="hold")
    envelope = ControlPlaneEventEnvelope(service="aiuditor", tenant_id=tenant,
                                         event_type=kind, payload=row.to_event_payload())
    with engine.begin() as db:
        db.execute(text("SELECT set_config('app.current_tenant_id', :id, true)"), {"id": str(tenant)})
        enqueue(db, envelope, event_id=uuid4())


def peer_certificate(tmp_path):
    """Use a named leaf with a noncritical IP SAN for both TLS stacks."""
    ca = trustme.CA()
    issuer = x509.load_pem_x509_certificate(ca.cert_pem.bytes())
    signer = serialization.load_pem_private_key(ca.private_key_pem.bytes(), password=None)
    private = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "TEST loopback")]))
        .issuer_name(issuer.subject)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address(HOST))]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False)
        .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(signer, hashes.SHA256())
    )
    root, cert, key = (tmp_path / name for name in ("root.pem", "cert.pem", "key.pem"))
    root.write_bytes(ca.cert_pem.bytes())
    cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key.touch(mode=0o600, exist_ok=False)
    key.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return str(root), str(cert), str(key)


@pytest.mark.asyncio
async def test_outbound_reconnect_and_revocation(owner, monkeypatch, tmp_path):
    grant = Enrollment(host=HOST, tenant=uuid4(), instance=uuid4(), token=secrets.token_urlsafe(),
                       purposes={"approval", "enforcement", "audit"})
    with owner.begin() as db:
        db.execute(text("INSERT INTO public.tenants(id,name,is_active) VALUES(:id,:name,true)"),
                   {"id": grant.tenant, "name": str(grant.tenant)})
    peer = Peer(owner, grant)
    root, cert, key = peer_certificate(tmp_path)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    config.load_cert_chain(cert, key)

    async def send():
        return await run_once(owner, grant, ca_file=root)

    async with await asyncio.start_server(peer.tcp, HOST, 0, ssl=tls) as tcp:
        port = tcp.sockets[0].getsockname()[1]
        monkeypatch.setattr(transport, "PORT", port)
        udp = await serve(HOST, port, configuration=config, create_protocol=peer.protocol)
        try:
            seed(owner, grant.tenant, APPROVAL_RESOLVED_V1)
            count = await run_once(owner)
            assert count == 0
            assert not peer.protocols
            count = await send()
            assert count == 1
            assert peer.protocols == ["udp"]
        finally:
            udp.close()

        monkeypatch.setattr(transport, "QUIC_TIMEOUT", 0.25)
        seed(owner, grant.tenant, CONTRACT_VIOLATED_V1)
        peer.interrupt = True
        with pytest.raises(httpx.TransportError):
            await send()
        peer.interrupt = False
        count = await send()
        assert count == 1
        assert peer.protocols[-2:] == ["tcp", "tcp"]

        seed(owner, grant.tenant, POLICY_CREATED_V1)
        peer.grant = None
        with pytest.raises(transport.Rejected):
            await send()
        with owner.connect() as db:
            assert db.scalar(text("SELECT count(*) FROM test_aiuditor_pending WHERE NOT delivered")) == 1
        peer.grant = grant
        count = await send()
        assert count == 1
        count = await send()
        assert count == 0
        with owner.connect() as db:
            assert db.scalar(text("SELECT count(*) FROM test_effect")) == 1
            assert sorted(db.scalars(text("SELECT purpose FROM test_peer_inbox"))) == [
                "approval", "audit", "enforcement",
            ]

    # The internal relay still owns delivery of all complete envelopes.
    delivered = []
    count = relay_batch(owner, grant.tenant, lambda op, _: delivered.append(op))
    assert count == 3
    assert len(set(delivered)) == 3
