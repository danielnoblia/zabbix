"""Both checks must report a TLS error that comes after the certificates (2026-12: a FortiGate signed
with the wrong curve for a P-384 key; openssl got the whole chain, then "wrong curve" - the checks
said OK). openssl s_client is replaced by recorded output; parsing the certificates uses the real
openssl. Run: python3 -m pytest -q templates/monitor_certificate_and_chains/tests"""
import datetime
import importlib.util
import json
import os

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HERE = os.path.dirname(os.path.abspath(__file__))
HOST = "www.example.com"
WRONG_CURVE = ("406726FF87760000:error:0A00017A:SSL routines:tls12_check_peer_sigalg:wrong curve:"
               "../ssl/t1_lib.c:1542:\n")
EOF_AFTER_HANDSHAKE = ("40E7A1F2C07F0000:error:0A000126:SSL routines:ssl3_read_bytes:unexpected eof while "
                       "reading:../ssl/record/rec_layer_s3.c:317:\n")


def load(rel, name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, "..", rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def chain():
    """CA + P-384 leaf for HOST, as PEM strings."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key, leaf_key = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP384R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test YE1")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
          .not_valid_after(now + datetime.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(ca_key, hashes.SHA384()))
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)]))
            .issuer_name(ca_name).public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=60))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
            .sign(ca_key, hashes.SHA384()))
    return [c.public_bytes(serialization.Encoding.PEM).decode() for c in (leaf, ca)]


def s_client_output(pems):
    certs = "".join(f" {i} s:CN = x\n   i:CN = Test YE1\n{pem}" for i, pem in enumerate(pems))
    return (f"CONNECTED(00000003)\n---\nCertificate chain\n{certs}---\nServer certificate\n"
            "Server public key is 384 bit\n---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
            "Verify return code: 0 (ok)\n")


@pytest.fixture
def fake_s_client(monkeypatch):
    def install(mod, stderr, code):
        real = mod.run_openssl
        out = s_client_output(chain())

        def run(args, stdin_bytes=None):
            if args[0] == "s_client":
                return out, stderr, code
            return real(args, stdin_bytes)
        monkeypatch.setattr(mod, "run_openssl", run)
    return install


def zabbix(fake_s_client, capsys, monkeypatch, stderr, code):
    mod = load("externalscripts/check_cert_chain.py", "check_cert_chain")
    fake_s_client(mod, stderr, code)
    monkeypatch.setattr("sys.argv", ["check_cert_chain.py", HOST, "443"])
    mod.main()
    return json.loads(capsys.readouterr().out)


def checkmk(fake_s_client, capsys, monkeypatch, stderr, code):
    mod = load("checkmk/itt_check_ssl_chain.py", "itt_check_ssl_chain")
    fake_s_client(mod, stderr, code)
    monkeypatch.setattr("sys.argv", ["itt_check_ssl_chain.py", "-H", HOST])
    with pytest.raises(SystemExit) as e:
        mod.main()
    return e.value.code, capsys.readouterr().out


def test_zabbix_wrong_curve_is_an_error_with_the_certificate_kept(fake_s_client, capsys, monkeypatch):
    r = zabbix(fake_s_client, capsys, monkeypatch, WRONG_CURVE, 1)
    assert r["status"] == "error"
    assert r["error"] == "TLS handshake failed: wrong curve (tls12_check_peer_sigalg)"
    assert r["handshake_ok"] == 0 and r["openssl_exit"] == 1
    assert r["leaf_cert"]["days_remaining"] > 50          # expiry items keep working


def test_zabbix_eof_after_handshake_is_ok(fake_s_client, capsys, monkeypatch):
    r = zabbix(fake_s_client, capsys, monkeypatch, EOF_AFTER_HANDSHAKE, 0)
    assert r["status"] == "ok" and r["handshake_ok"] == 1 and "error" not in r


def test_checkmk_wrong_curve_is_critical(fake_s_client, capsys, monkeypatch):
    code, out = checkmk(fake_s_client, capsys, monkeypatch, WRONG_CURVE, 1)
    assert code == 2
    assert "TLS handshake failed: wrong curve (tls12_check_peer_sigalg)" in out.splitlines()[0]
    assert "handshake_ok=0" in out


def test_checkmk_eof_after_handshake_is_not_a_finding(fake_s_client, capsys, monkeypatch):
    code, out = checkmk(fake_s_client, capsys, monkeypatch, EOF_AFTER_HANDSHAKE, 0)
    assert code == 0 and "handshake failed" not in out.splitlines()[0].split("|")[0].lower()
    assert "Handshake:          OK" in out
