#!/usr/bin/env python3
"""
itt_check_ssl_chain.py - SSL/TLS certificate and chain check (CheckMK/Nagios compatible)
Requires: openssl in PATH, Python 3.6+

SETUP (CheckMK):
  1. Copy to ~/local/lib/nagios/plugins/ on the CheckMK site server
  2. chmod +x itt_check_ssl_chain.py
  3. In CheckMK Setup: add as "Classical active check" on the relevant host
     Command: itt_check_ssl_chain.py -H $HOSTADDRESS$ -p 443

Usage: itt_check_ssl_chain.py -H <hostname> [-i <ip>] [-p <port>] [-w <warn_days>] [-c <crit_days>] [-s <spki_pin>]

Exit codes: 0=OK, 1=WARNING, 2=CRITICAL, 3=UNKNOWN

1.2.0: WARNING when the server speaks TLS 1.3 but a handshake offering only TLS_AES_256_GCM_SHA384
       fails (FortiOS before 7.4.13, SSL-offload VIP with an ECDSA certificate); --no-aes256-check
1.1.0: a TLS error after the certificates arrived (e.g. "wrong curve") is CRITICAL - before, the
       check only looked at the certificates and said OK while strict clients could not connect
"""

import os
import sys
import subprocess
import re
import argparse
import tempfile
import hashlib
import base64
from datetime import datetime, timezone

VERSION = "1.2.0"
CONNECT_TIMEOUT = 15

STATE_OK = 0
STATE_WARNING = 1
STATE_CRITICAL = 2
STATE_UNKNOWN = 3
STATE_NAMES = {0: "OK", 1: "WARNING", 2: "CRITICAL", 3: "UNKNOWN"}
STATE_NUMBERS = {'OK': STATE_OK, 'WARNING': STATE_WARNING, 'CRITICAL': STATE_CRITICAL, 'UNKNOWN': STATE_UNKNOWN}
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


def fetch_server_chain(ip, hostname, port):
    stdout, stderr, _ = run_openssl(
        ["s_client", "-connect", f"{ip}:{port}", "-showcerts", "-servername", hostname],
        stdin_bytes=b"\n",
    )
    return stdout, stderr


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


def extract_pem_certs(output):
    return re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        output, re.DOTALL
    )


def extract_tls_version(output):
    m = re.search(r"Protocol\s*:\s*(.+)", output)
    if m:
        return m.group(1).strip()
    m = re.search(r"New,\s*(TLSv[\d.]+|SSLv[\d.]+)", output)
    if m:
        return m.group(1).strip()
    return "unknown"


def parse_cert(pem_cert):
    stdout, _, _ = run_openssl(
        ["x509", "-text", "-noout", "-nameopt", "RFC2253,sep_comma_plus"],
        stdin_bytes=pem_cert.encode()
    )
    thumbprint, _, _ = run_openssl(
        ["x509","-noout","-fingerprint","-sha1"],
        stdin_bytes=pem_cert.encode()
    )

    info = {}
    info["thumbprint"] = thumbprint.split("=", 1)[1].strip() if "=" in thumbprint else ""
    m = re.search(r"Subject:\s*(.+)", stdout)
    info["subject"] = m.group(1).strip() if m else ""

    m = re.search(r"Issuer:\s*(.+)", stdout)
    info["issuer"] = m.group(1).strip() if m else ""

    m = re.search(r"Not After\s*:\s*(.+)", stdout)
    if m:
        try:
            dt = datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z")
            dt = dt.replace(tzinfo=timezone.utc)
            info["not_after"] = dt.isoformat()
            delta = dt - datetime.now(timezone.utc)
            info["days_remaining"] = delta.days
            info["is_expired"] = delta.days < 0
        except ValueError:
            pass

    san_match = re.search(r"Subject Alternative Name:\s*\n\s*(.+)", stdout)
    if san_match:
        info["san"] = [
            s.strip().replace("DNS:", "")
            for s in san_match.group(1).split(",")
            if "DNS:" in s
        ]
    else:
        info["san"] = []
    info["is_ca"] = "CA:TRUE" in stdout or "CA: TRUE" in stdout
    info["is_self_signed"] = bool(
        info.get("subject") and info["subject"] == info.get("issuer")
    )

    return info


def check_hostname_match(hostname, cert_info):
    for san in cert_info.get("san", []):
        if san.startswith("*."):
            parts = hostname.split(".")
            if len(parts) >= 2 and ".".join(parts[1:]).lower() == san[2:].lower():
                return True
        elif san.lower() == hostname.lower():
            return True

    cn_m = re.search(r"CN=([^,]+)", cert_info.get("subject", ""))
    if cn_m:
        cn = cn_m.group(1).strip()
        if cn.startswith("*."):
            parts = hostname.split(".")
            if len(parts) >= 2 and ".".join(parts[1:]).lower() == cn[2:].lower():
                return True
        elif cn.lower() == hostname.lower():
            return True
    return False


def verify_chain(pem_certs, cert_infos, s_client_output):
    """
    Verify that the certificate chain the server presented is complete.

    If the server included a self-signed root, perform a self-contained verify
    using only the presented certs. If no root was sent (e.g. DigiCert), fall
    back to the Verify return code from openssl s_client.

    Returns True if chain is complete, False if broken.
    """
    if not pem_certs:
        return False

    trust_anchor_pems = [
        pem_certs[i] for i, c in enumerate(cert_infos)
        if c.get("is_self_signed") and c.get("is_ca")
    ]
    intermediate_pems = [
        pem_certs[i] for i, c in enumerate(cert_infos)
        if i > 0 and not c.get("is_self_signed")
    ]

    if not trust_anchor_pems:
        m = re.search(r"Verify return code:\s*(\d+)", s_client_output)
        verify_code = int(m.group(1)) if m else -1
        return verify_code == 0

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
        return returncode == 0

    finally:
        for p in tmp_files:
            try:
                os.unlink(p)
            except OSError:
                pass


def _dn_attrs(dn):
    return frozenset(attr.strip() for attr in dn.split(",") if attr.strip())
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


def plugin_exit(state, summary, details=None, perfdata=None):
    perf_str = " | " + " ".join(perfdata) if perfdata else ""
    print(f"{STATE_NAMES[state]} - {summary}{perf_str}")
    if details:
        for line in details:
            print(line)
    sys.exit(state)


def main():
    parser = argparse.ArgumentParser(
        description="SSL/TLS certificate and chain check for CheckMK/Nagios"
    )
    parser.add_argument("-H", "--hostname", required=True, help="Hostname to check")
    parser.add_argument("-p", "--port", type=int, default=443, help="TCP port (default: 443)")
    parser.add_argument("-w", "--warning", type=int, default=14, help="Warning days before expiry (default: 14)")
    parser.add_argument("-c", "--critical", type=int, default=7, help="Critical days before expiry (default: 7)")
    parser.add_argument("-s", "--spki-pin", default="", help="Expected SHA-256 SPKI pin (base64). Leave empty to disable pin check.")
    parser.add_argument("-l", "--level", type=str, default='WARNING', choices=['OK', 'WARNING', 'CRITICAL', 'UNKNOWN'], help="Default level for chain/hostname/self-signed findings (default WARNING)")
    parser.add_argument("-i", "--ip", type=str, default='', help="IP Address")
    parser.add_argument("--no-aes256-check", action="store_true", help="Skip the TLS 1.3 AES-256-GCM handshake")
    args = parser.parse_args()
    if len(args.ip) > 4:
        ip = args.ip
    else:
        ip = args.hostname
    level = STATE_NUMBERS[args.level]

    hostname = args.hostname
    port = args.port
    warn_days = args.warning
    crit_days = args.critical
    expected_spki_pin = args.spki_pin

    try:
        s_client_out, s_client_err = fetch_server_chain(ip,hostname, port)
        pem_certs = extract_pem_certs(s_client_out)
        issues = []
        state = STATE_OK
        if not pem_certs:
            err = s_client_err.lower()
            if "connection refused" in err:
                msg = f"Connection refused to {hostname}:{port}"
            elif "name or service not known" in err or "could not connect" in err:
                msg = f"DNS resolution failed for {hostname}"
            elif "timed out" in err or "timeout" in err:
                msg = f"Connection timed out to {hostname}:{port}"
            else:
                msg = f"No certificates received from {hostname}:{port}"
            plugin_exit(STATE_UNKNOWN, msg)

        tls_version = extract_tls_version(s_client_out)
        cert_infos = [parse_cert(p) for p in pem_certs]
        last_issuer = None
        wrong_order = False
        thumb_print = None
        for cert in cert_infos:
            if thumb_print == None:
                thumb_print = cert["thumbprint"]
            if last_issuer != None and last_issuer != cert["subject"]:
                wrong_order = True
            last_issuer = cert["issuer"]
        if wrong_order:
            issues.append(f"Certificate chain in the wrong order")
            state = STATE_WARNING
        leaf = cert_infos[0]

        hostname_match = check_hostname_match(hostname, leaf)
        days_remaining = leaf.get("days_remaining")
        is_expired = leaf.get("is_expired", False)
        is_self_signed = leaf.get("is_self_signed", False)
        if days_remaining is None:
            plugin_exit(STATE_UNKNOWN, f"Could not parse certificate expiry date for {hostname}:{port}")

        depth = len(cert_infos)
        leaf_issuer = leaf.get("issuer", "")
        issuing_ca_in_chain = any(
            _dn_attrs(cert_infos[i].get("subject", "")) == _dn_attrs(leaf_issuer)
            for i in range(1, depth)
        )
        chain_verified = verify_chain(pem_certs, cert_infos, s_client_out + s_client_err)
        if is_self_signed:
            issuing_ca_in_chain = True

        cn = get_cn(leaf.get("subject", hostname))

        # Evaluate issues, worst state wins

        tls_error = handshake_error(s_client_err)
        if tls_error:
            issues.append(tls_error)
            state = STATE_CRITICAL

        aes256 = -1
        if tls_version == "TLSv1.3" and not tls_error and not args.no_aes256_check:
            aes256 = tls13_aes256_ok(ip, port, hostname)
            if not aes256:
                issues.append("TLS 1.3 without AES-256-GCM (clients that require it cannot connect)")
                state = max(state, STATE_WARNING)

        if is_expired:
            issues.append(f"certificate EXPIRED ({abs(days_remaining)} days ago)")
            state = STATE_CRITICAL
        elif days_remaining <= crit_days:
            issues.append(f"expires in {days_remaining} days")
            state = max(state, STATE_CRITICAL)
        elif days_remaining <= warn_days:
            issues.append(f"expires in {days_remaining} days")
            state = max(state, STATE_WARNING)

        if not issuing_ca_in_chain and not is_self_signed:
            issues.append("issuing CA missing from TLS chain")
            state = max(state, level)

        if not chain_verified and not is_self_signed:
            issues.append("incomplete or unverifiable chain")
            state = max(state, level)

        if not hostname_match:
            issues.append(f"hostname mismatch (cert CN: {cn})")
            state = max(state, level)

        if is_self_signed:
            issues.append("self-signed certificate")
            state = max(state, level)

        spki_pin = get_spki_pin(pem_certs[0])
        spki_pin_mismatch = bool(expected_spki_pin and spki_pin != expected_spki_pin)
        if spki_pin_mismatch:
            issues.append("SPKI pin mismatch — public key has changed")
            state = max(state, STATE_CRITICAL)

        # Performance data (for CheckMK graphs and thresholds)
        perfdata = [
            f"days_remaining={days_remaining};{warn_days};{crit_days};;",
            f"issuing_ca_in_chain={1 if issuing_ca_in_chain else 0};;;;",
            f"chain_verified={1 if chain_verified else 0};;;;",
            f"hostname_match={1 if hostname_match else 0};;;;",
            f"chain_depth={depth};;;;",
            f"handshake_ok={0 if tls_error else 1};;;;",
            f"tls13_aes256={aes256};;;;",
        ]

        # Summary line
        if state == STATE_OK:
            summary = (
                f"{hostname}:{port} - {cn}, {days_remaining} days remaining, "
                f"chain depth={depth}, {tls_version}"
            )
        else:
            summary = f"{hostname}:{port} - {'; '.join(issues)}"

        # Detail lines (shown in CheckMK service details)
        details = [
            f"Subject:            {cn}",
            f"Issuer:             {get_cn(leaf.get('issuer', ''))}",
            f"Expires:            {leaf.get('not_after', 'unknown')} ({days_remaining} days)",
            f"TLS version:        {tls_version}",
            f"Handshake:          {tls_error or 'OK'}",
            f"TLS 1.3 AES-256:    {({1: 'OK', 0: 'NOT OFFERED', -1: 'not tested'})[aes256]}",
            f"Chain depth:        {depth}",
            f"Issuing CA present: {'Yes' if issuing_ca_in_chain else 'NO - missing from handshake'}",
            f"Chain verified:     {'Yes' if chain_verified else 'NO - chain incomplete or unverifiable'}",
            f"Hostname match:     {'Yes' if hostname_match else 'NO - mismatch'}",
            f"SPKI pin:           {spki_pin or 'unavailable'}",
        ]
        if spki_pin_mismatch:
            details.append(f"  Expected pin:     {expected_spki_pin}")
        details += [
            f"Chain Order:        {'Chain incorrect' if wrong_order else 'Chain correct'}",
            f"Thumbprint (SHA-1): {thumb_print}",
            f"Check version:      {VERSION}",
            "",
            "Certificate path:",
        ]
        for i, cert in enumerate(cert_infos):
            role = "leaf" if i == 0 else ("root" if cert.get("is_self_signed") else "intermediate")
            days = cert.get("days_remaining", "?")
            details.append(f"  [{i}] {get_cn(cert.get('subject', ''))} ({role}, {days} days)")

        plugin_exit(state, summary, details, perfdata)

    except TimeoutError as e:
        plugin_exit(STATE_UNKNOWN, str(e))
    except RuntimeError as e:
        plugin_exit(STATE_UNKNOWN, str(e))
    except Exception as e:
        plugin_exit(STATE_UNKNOWN, f"{type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
