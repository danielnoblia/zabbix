#!/usr/bin/env python3
"""
check_cert_chain.py - SSL/TLS certificate and chain monitor for Zabbix
External check script: place in the Zabbix ExternalScripts directory.
Requires: openssl in PATH, Python 3.6+

Usage: check_cert_chain.py <hostname> <port>
Output: JSON on stdout (always valid JSON, never raw exceptions)

1.3.0: tls13_aes256 - when the server speaks TLS 1.3, a second handshake offering only
       TLS_AES_256_GCM_SHA384 (1 ok, 0 failed, -1 not tested); FortiOS before 7.4.13 fails it on
       SSL-offload VIPs with ECDSA certificates
1.2.0: a TLS error after the certificates arrived (handshake_error) gives status "error" with
       the certificate data kept; handshake_ok and openssl_exit in the JSON
1.1.1: a self-signed certificate is a trust anchor only if it is a CA
1.1.0: leaf thumbprint (SHA-1) and SHA-256 fingerprint, serial as upper case
       hex (openssl -serial), chain order check (chain_ordered, chain_order_break)
"""

import os
import sys
import json
import subprocess
import re
import tempfile
import hashlib
import base64
from datetime import datetime, timezone

VERSION = "1.3.0"
CONNECT_TIMEOUT = 15


def run_openssl(args, stdin_bytes=None):
    try:
        result = subprocess.run(
            ["openssl"] + args,
            input=stdin_bytes,
            capture_output=True,
            timeout=CONNECT_TIMEOUT,
        )
        return (
            result.stdout.decode("utf-8", errors="replace"),
            result.stderr.decode("utf-8", errors="replace"),
            result.returncode,
        )
    except subprocess.TimeoutExpired:
        raise TimeoutError(f"openssl {args[0]} timed out after {CONNECT_TIMEOUT}s")
    except FileNotFoundError:
        raise RuntimeError("openssl not found in PATH")


def fetch_server_chain(hostname, port):
    """Connect to server and retrieve all presented PEM certificates plus metadata."""
    stdout, stderr, code = run_openssl(
        [
            "s_client",
            "-connect", f"{hostname}:{port}",
            "-showcerts",
            "-servername", hostname,
        ],
        stdin_bytes=b"\n",
    )
    return stdout, stderr, code


# A TLS error from openssl after the certificates arrived (e.g. 2026-12: FortiGate signed with the
# wrong curve for a P-384 key - "tls12_check_peer_sigalg:wrong curve"). The chain looks fine, but
# strict clients cannot connect. "unexpected eof while reading" comes after a successful handshake
# when the server closes without close_notify - harmless, not a failure.
_SSL_ERROR = re.compile(r"^[0-9A-Fa-f]+:error:[0-9A-Fa-f]+:SSL routines:([^:]*):([^:\n]*)", re.M)
_BENIGN_SSL_ERRORS = ("unexpected eof while reading",)


def handshake_error(stderr):
    """'TLS handshake failed: <reason> (<function>)' when openssl reported a TLS error, else ''."""
    for func, reason in _SSL_ERROR.findall(stderr or ""):
        if reason.strip().lower() not in _BENIGN_SSL_ERRORS:
            return f"TLS handshake failed: {reason.strip()} ({func.strip()})"
    return ""


# A second handshake offering only TLS_AES_256_GCM_SHA384 (TLS 1.3). Lab 2026-12-22, FortiOS 7.4.3,
# server-load-balance VIP: with any ECDSA certificate (P-256 and P-384) the FortiGate never offers
# AES-256-GCM in TLS 1.3 and closes the connection; with RSA it does. Normal clients fall back to
# ChaCha20/AES-128, so the first handshake looks fine - clients that accept only AES-256 fail.
# Fixed in FortiOS 7.4.13 / 7.6.8 / 8.0.1.
def tls13_aes256_ok(host, port, servername):
    """1 when a TLS 1.3 handshake with only TLS_AES_256_GCM_SHA384 succeeds, else 0."""
    try:
        stdout, _stderr, _code = run_openssl(
            ["s_client", "-connect", f"{host}:{port}", "-servername", servername,
             "-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384"],
            stdin_bytes=b"\n",
        )
    except TimeoutError:
        return 0
    return 1 if re.search(r"Cipher is TLS_AES_256_GCM_SHA384", stdout) else 0


def extract_pem_certs(s_client_output):
    """Return list of PEM certificate strings from openssl s_client output."""
    return re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        s_client_output,
        re.DOTALL,
    )


def extract_tls_version(s_client_output):
    """Extract negotiated TLS/SSL version from s_client output."""
    m = re.search(r"Protocol\s*:\s*(.+)", s_client_output)
    if m:
        return m.group(1).strip()
    m = re.search(r"New,\s*(TLSv[\d.]+|SSLv[\d.]+)", s_client_output)
    if m:
        return m.group(1).strip()
    return "unknown"


def pem_to_der(pem_cert):
    """Return the DER bytes of a PEM certificate, or b"" if it cannot be decoded."""
    body = re.sub(r"-----(BEGIN|END) CERTIFICATE-----|\s", "", pem_cert)
    try:
        return base64.b64decode(body, validate=True)
    except (ValueError, TypeError):
        return b""


def format_fingerprint(digest):
    return ":".join(f"{b:02X}" for b in digest)


def check_chain_order(cert_infos):
    """
    Return (chain_ordered, chain_order_break). Each certificate must be issued by
    the next one in the order the server sent them (issuer == next subject).
    chain_order_break is the index of the first certificate that is not the issuer
    of the one before it, or -1 when the order is correct.
    """
    for i in range(len(cert_infos) - 1):
        if cert_infos[i].get("issuer") != cert_infos[i + 1].get("subject"):
            return 0, i + 1
    return 1, -1


def parse_cert(pem_cert):
    """Parse a single PEM certificate via openssl x509 -text."""
    stdout, _, _ = run_openssl(
        ["x509", "-text", "-noout", "-serial", "-nameopt", "RFC2253,sep_comma_plus"],
        stdin_bytes=pem_cert.encode(),
    )

    info = {}

    m = re.search(r"Subject:\s*(.+)", stdout)
    info["subject"] = m.group(1).strip() if m else ""

    m = re.search(r"Issuer:\s*(.+)", stdout)
    info["issuer"] = m.group(1).strip() if m else ""

    # Serial as upper case hex with even length, as openssl, FortiGate and
    # Windows show it (the -text output is lower case, or decimal for short serials)
    m = re.search(r"^serial=([0-9A-Fa-f]+)\s*$", stdout, re.MULTILINE)
    info["serial"] = m.group(1).upper() if m else ""

    # Fingerprints of the DER encoding, AB:CD:... as openssl prints them.
    # SHA-1 is what Windows calls "Thumbprint" (shown there without colons).
    der = pem_to_der(pem_cert)
    info["fingerprint_sha1"] = format_fingerprint(hashlib.sha1(der).digest()) if der else ""
    info["fingerprint_sha256"] = format_fingerprint(hashlib.sha256(der).digest()) if der else ""

    m = re.search(r"Not Before\s*:\s*(.+)", stdout)
    if m:
        try:
            dt = datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z")
            info["not_before"] = dt.replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            info["not_before"] = m.group(1).strip()

    m = re.search(r"Not After\s*:\s*(.+)", stdout)
    if m:
        try:
            dt = datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z")
            dt = dt.replace(tzinfo=timezone.utc)
            info["not_after"] = dt.isoformat()
            delta = dt - datetime.now(timezone.utc)
            info["days_remaining"] = delta.days
            info["is_expired"] = 1 if delta.days < 0 else 0
        except ValueError:
            info["not_after"] = m.group(1).strip()
            info["days_remaining"] = -999
            info["is_expired"] = 1

    # Subject Alternative Names
    san_match = re.search(r"Subject Alternative Name:\s*\n\s*(.+)", stdout)
    if san_match:
        san_text = san_match.group(1).strip()
        info["san"] = [
            s.strip().replace("DNS:", "")
            for s in san_text.split(",")
            if "DNS:" in s
        ]
    else:
        info["san"] = []

    info["is_ca"] = 1 if ("CA:TRUE" in stdout or "CA: TRUE" in stdout) else 0
    info["is_self_signed"] = (
        1 if (info.get("subject") and info["subject"] == info.get("issuer")) else 0
    )

    return info


def check_hostname_match(hostname, cert_info):
    """Return 1 if hostname matches any SAN or CN, 0 otherwise."""
    for san in cert_info.get("san", []):
        if san.startswith("*."):
            wildcard_domain = san[2:]
            parts = hostname.split(".")
            if len(parts) >= 2 and ".".join(parts[1:]).lower() == wildcard_domain.lower():
                return 1
        elif san.lower() == hostname.lower():
            return 1

    # Fallback: CN from subject (legacy, but still common)
    cn_m = re.search(r"CN=([^,]+)", cert_info.get("subject", ""))
    if cn_m:
        cn = cn_m.group(1).strip()
        if cn.startswith("*."):
            wildcard_domain = cn[2:]
            parts = hostname.split(".")
            if len(parts) >= 2 and ".".join(parts[1:]).lower() == wildcard_domain.lower():
                return 1
        elif cn.lower() == hostname.lower():
            return 1

    # No SANs at all and no CN match → if SANs are present, no match; CN already checked
    return 0


def verify_chain(pem_certs, cert_infos, s_client_output):
    """
    Verify that the certificate chain the server presented is complete.

    Strategy:
    - If the server included a self-signed root (e.g. ISRG Root X1), perform a
      self-contained openssl verify using only the presented certs. This catches
      missing cross-signed intermediates (Root YR, Root YE, ISRG Root X2) regardless
      of the Zabbix server's own trust store.
    - If no self-signed root was sent (e.g. DigiCert, where the root is in the
      system trust store and intentionally omitted), fall back to the Verify return
      code from openssl s_client. Code 0 = OK, anything else = broken.

    Returns 1 if chain is complete, 0 if broken.
    """
    if not pem_certs:
        return 0

    trust_anchor_pems = [
        # Only a self-signed CA is a trust anchor: a self-signed server
        # certificate must not verify itself (same fix as the CheckMK check)
        pem_certs[i] for i, c in enumerate(cert_infos)
        if c.get("is_self_signed") and c.get("is_ca")
    ]
    intermediate_pems = [
        pem_certs[i] for i, c in enumerate(cert_infos)
        if i > 0 and not c.get("is_self_signed")
    ]

    if not trust_anchor_pems:
        # Server omitted root — fall back to s_client verify return code
        m = re.search(r"Verify return code:\s*(\d+)", s_client_output)
        verify_code = int(m.group(1)) if m else -1
        return 1 if verify_code == 0 else 0

    tmp_files = []
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix="_ca.pem", delete=False) as f:
            f.write("\n".join(trust_anchor_pems))
            ca_path = f.name
            tmp_files.append(ca_path)

        with tempfile.NamedTemporaryFile(mode="w", suffix="_leaf.pem", delete=False) as f:
            f.write(pem_certs[0])
            leaf_path = f.name
            tmp_files.append(leaf_path)

        args = ["verify", "-CAfile", ca_path]

        if intermediate_pems:
            with tempfile.NamedTemporaryFile(mode="w", suffix="_chain.pem", delete=False) as f:
                f.write("\n".join(intermediate_pems))
                chain_path = f.name
                tmp_files.append(chain_path)
            args += ["-untrusted", chain_path]

        args.append(leaf_path)
        _, _, returncode = run_openssl(args)
        return 1 if returncode == 0 else 0

    finally:
        for p in tmp_files:
            try:
                os.unlink(p)
            except OSError:
                pass


def get_spki_pin(pem_cert):
    """Compute SHA-256 SPKI pin (base64) — standard HPKP/TLS-pinning format."""
    pubkey_pem, _, rc = run_openssl(
        ["x509", "-pubkey", "-noout"],
        stdin_bytes=pem_cert.encode(),
    )
    if rc != 0 or not pubkey_pem.strip():
        return ""
    try:
        der_result = subprocess.run(
            ["openssl", "pkey", "-pubin", "-outform", "DER"],
            input=pubkey_pem.encode(),
            capture_output=True,
            timeout=CONNECT_TIMEOUT,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ""
    if der_result.returncode != 0 or not der_result.stdout:
        return ""
    return base64.b64encode(hashlib.sha256(der_result.stdout).digest()).decode()


def get_cn(subject):
    m = re.search(r"CN=([^,]+)", subject)
    return m.group(1).strip() if m else subject


def classify_connection_error(stderr):
    err = stderr.lower()
    if "connection refused" in err:
        return "Connection refused"
    if "name or service not known" in err or "could not connect" in err or "no such host" in err:
        return "DNS resolution or connection failed"
    if "timed out" in err or "timeout" in err:
        return "Connection timed out"
    if "certificate verify failed" in err:
        return f"TLS verify failed: {stderr[:200].strip()}"
    if "ssl routines" in err:
        return f"TLS error: {stderr[:200].strip()}"
    return f"Connection failed: {stderr[:200].strip()}"


def main():
    if len(sys.argv) < 3:
        print(json.dumps({"status": "error", "error": "Usage: check_cert_chain.py <hostname> <port>"}))
        sys.exit(1)

    hostname = sys.argv[1]
    try:
        port = int(sys.argv[2])
    except ValueError:
        print(json.dumps({"status": "error", "error": f"Invalid port: {sys.argv[2]}"}))
        sys.exit(0)

    try:
        s_client_out, s_client_err, s_client_code = fetch_server_chain(hostname, port)
        pem_certs = extract_pem_certs(s_client_out)

        if not pem_certs:
            print(json.dumps({
                "status": "error",
                "error": classify_connection_error(s_client_err),
                "hostname": hostname,
                "port": port,
            }))
            return

        tls_version = extract_tls_version(s_client_out)
        cert_infos = [parse_cert(p) for p in pem_certs]
        leaf = cert_infos[0]
        leaf["hostname_match"] = check_hostname_match(hostname, leaf)
        leaf["spki_pin"] = get_spki_pin(pem_certs[0])

        depth = len(cert_infos)

        # Issuing CA check: the cert that directly signed the leaf must be present.
        leaf_issuer = leaf.get("issuer", "")
        issuing_ca_in_chain = 0
        for i in range(1, depth):
            if cert_infos[i].get("subject") == leaf_issuer:
                issuing_ca_in_chain = 1
                break

        # Chain completeness: verify leaf using presented certs as trust bundle.
        # Self-signed certs in the chain (e.g. ISRG Root X1) become trust anchors.
        # Returns 0 if the chain is broken (missing intermediate like Root YR / Root YE).
        chain_verified = verify_chain(pem_certs, cert_infos, s_client_out)

        # Chain order: servers such as HAProxy send the chain in file order.
        # Browsers reorder, strict clients may fail.
        chain_ordered, chain_order_break = check_chain_order(cert_infos)

        # Chain path (human-readable summary)
        chain_path = []
        for i, cert in enumerate(cert_infos):
            role = "leaf" if i == 0 else ("root" if cert.get("is_self_signed") else "intermediate")
            chain_path.append({
                "index": i,
                "cn": get_cn(cert.get("subject", f"cert-{i}")),
                "role": role,
                "is_self_signed": cert.get("is_self_signed", 0),
            })

        tls_error = handshake_error(s_client_err)
        aes256 = tls13_aes256_ok(hostname, port, hostname) if tls_version == "TLSv1.3" and not tls_error else -1
        result = {
            "status": "error" if tls_error else "ok",
            "script_version": VERSION,
            "hostname": hostname,
            "port": port,
            "tls_version": tls_version,
            "handshake_ok": 0 if tls_error else 1,
            "openssl_exit": s_client_code,
            "tls13_aes256": aes256,
            "leaf_cert": {
                "subject": leaf.get("subject", ""),
                "issuer": leaf.get("issuer", ""),
                "serial": leaf.get("serial", ""),
                "not_before": leaf.get("not_before", ""),
                "not_after": leaf.get("not_after", ""),
                "days_remaining": leaf.get("days_remaining", -999),
                "san": leaf.get("san", []),
                "hostname_match": leaf.get("hostname_match", 0),
                "is_expired": leaf.get("is_expired", 1),
                "is_self_signed": leaf.get("is_self_signed", 0),
                "spki_pin": leaf.get("spki_pin", ""),
                "fingerprint_sha1": leaf.get("fingerprint_sha1", ""),
                "fingerprint_sha256": leaf.get("fingerprint_sha256", ""),
            },
            "chain": {
                "depth": depth,
                "issuing_ca_in_chain": issuing_ca_in_chain,
                "chain_verified": chain_verified,
                "chain_ordered": chain_ordered,
                "chain_order_break": chain_order_break,
                "path": chain_path,
                "certs": [
                    {
                        "index": i,
                        "subject": c.get("subject", ""),
                        "issuer": c.get("issuer", ""),
                        "not_after": c.get("not_after", ""),
                        "days_remaining": c.get("days_remaining", 0),
                        "is_ca": c.get("is_ca", 0),
                        "is_self_signed": c.get("is_self_signed", 0),
                        "serial": c.get("serial", ""),
                        "fingerprint_sha1": c.get("fingerprint_sha1", ""),
                        "fingerprint_sha256": c.get("fingerprint_sha256", ""),
                    }
                    for i, c in enumerate(cert_infos)
                ],
            },
        }

        if tls_error:
            result["error"] = tls_error
        print(json.dumps(result))

    except TimeoutError as e:
        print(json.dumps({"status": "error", "error": str(e), "hostname": hostname, "port": port}))
    except RuntimeError as e:
        print(json.dumps({"status": "error", "error": str(e), "hostname": hostname, "port": port}))
    except Exception as e:
        print(json.dumps({
            "status": "error",
            "error": f"{type(e).__name__}: {e}",
            "hostname": hostname,
            "port": port,
        }))


if __name__ == "__main__":
    main()
