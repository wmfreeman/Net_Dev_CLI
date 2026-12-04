"""Management certificates trusted on first use when verify_ssl is false (config/known_certs.txt)."""

import hashlib
import os
import re
import ssl

from net_dev_cli.paths import APP_TITLE, CERTS_PATH
from net_dev_cli.console import confirm, print_table, stage
from net_dev_cli.ssh import ssh_host
from net_dev_cli.paloalto.api import CONNECT_TIMEOUT, FAIL, SKIPPED, connection_error_text, ident, parallel


# known_certs.txt: the certificates trusted on first use while verify_ssl is false
CERTS_HEADER = (
    f"# {APP_TITLE}: firewall management certificates, trusted the first time each one connected\n"
    "# (verify_ssl: false). Every later connection to that address has to present the same certificate\n"
    "# (its SHA-256), or the tool refuses it before anything is sent. One per line: <address>:<port> <sha256>.\n"
    "# If a certificate was replaced on purpose (renewed, or a replacement firewall), delete its line and\n"
    "# connect again to trust the new one.\n"
)
FINGERPRINT = re.compile(r'^[0-9a-f]{64}$')


def pin_key(fw):
    """How fw's certificate is filed in known_certs.txt: the address the API connects to, and its port."""
    return f"{ssh_host(fw).lower()}:{fw.port}"


def certificate_fingerprint(fw):
    """The SHA-256 (hex) of the certificate fw's management interface presents. Nothing is sent; the
    certificate isn't checked against any CA."""
    pem = ssl.get_server_certificate((ssh_host(fw), fw.port), timeout=CONNECT_TIMEOUT)
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def read_pins():
    """{'address:port': sha256} from known_certs.txt - empty if it doesn't exist yet."""
    try:
        lines = CERTS_PATH.read_text(encoding='utf-8').splitlines()
    except FileNotFoundError:
        return {}
    pins = {}
    for line in lines:
        fields = line.split('#', 1)[0].split()
        if len(fields) == 2 and FINGERPRINT.match(fields[1].lower()):
            pins[fields[0].lower()] = fields[1].lower()
    return pins


def add_pins(new):
    """Add {'address:port': sha256} to known_certs.txt (created with an explanation the first time)."""
    try:
        text = CERTS_PATH.read_text(encoding='utf-8')
    except FileNotFoundError:
        text = CERTS_HEADER
    if text and not text.endswith('\n'):
        text += '\n'
    text += ''.join(f"{address} {fingerprint}\n" for address, fingerprint in new.items())
    CERTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    temp = CERTS_PATH.with_name(CERTS_PATH.name + '.tmp')
    temp.write_text(text, encoding='utf-8')
    os.replace(temp, CERTS_PATH)


def check_certificates(firewalls):
    """verify_ssl false: pin each firewall's certificate before anything is sent to it (trust on first
    use). A certificate seen before (known_certs.txt) has to be the same one; new ones are listed and
    trusted only if you say so. Returns the firewalls that can go on to authenticate; the rest are marked
    FAIL (changed, or unreadable) or SKIPPED (not trusted), with the reason."""
    pending = [fw for fw in firewalls if fw.needs_pin and not fw.fingerprint]
    if not pending:
        return firewalls
    try:
        pins = read_pins()
    except (OSError, UnicodeDecodeError) as e:
        stage('Certificates')
        problem = f"can't read {CERTS_PATH} ({getattr(e, 'strerror', None) or e})"
        print(f"verify_ssl is false and {problem}, so nothing is sent to {len(pending)} firewall(s) until it "
              f"can be read.")
        for fw in pending:
            fw.auth_result, fw.auth_reason = FAIL, f"{problem} to check its certificate - nothing sent"
        return [fw for fw in firewalls if fw not in pending]
    stopped = set()

    def stop(fw, result, reason):
        fw.auth_result, fw.auth_reason = result, reason
        stopped.add(fw)

    new, changed, failed = {}, {}, {}
    for fw, outcome in parallel(certificate_fingerprint, pending).items():
        if isinstance(outcome, Exception):
            reason = (f"no answer within {CONNECT_TIMEOUT}s" if isinstance(outcome, TimeoutError)
                      else connection_error_text(outcome))
            failed[fw] = reason
            stop(fw, FAIL, f"could not read its certificate: {reason}")
        elif pin_key(fw) not in pins:
            new[fw] = outcome
        elif pins[pin_key(fw)] != outcome:
            changed[fw] = (pins[pin_key(fw)], outcome)
            stop(fw, FAIL, f"its certificate has CHANGED since it was trusted - possible interception, nothing "
                           f"sent. If it was replaced on purpose, delete the {pin_key(fw)} line in "
                           f"{CERTS_PATH.name} and connect again")
        else:
            fw.pin(outcome)
    if new or changed or failed:
        stage('Certificates')
        print(f"verify_ssl is false, so each firewall's certificate is trusted the first time it connects and "
              f"has to match every time after ({CERTS_PATH}).")
    for fw, reason in failed.items():
        print(f"{fw}: could not read its certificate: {reason}")
    if changed:
        print(f"\nCHANGED since you trusted it - nothing is sent to these ({len(changed)}):")
        for fw, (was, now) in changed.items():
            print(f"  {fw}:\n    trusted {was}\n    now     {now}")
        print(f"If a certificate was replaced on purpose (renewed, or a replacement firewall), delete its line in "
              f"{CERTS_PATH} and connect again. Otherwise something may be intercepting the connection.")
    if new:
        print(f"\nNot seen before ({len(new)}) - check a fingerprint against the firewall's certificate if you "
              f"can (the web UI's, in your browser):")
        print_table([{**ident(fw), 'SHA-256 fingerprint': fingerprint} for fw, fingerprint in new.items()])
        if confirm(f"Trust {'this certificate' if len(new) == 1 else f'these {len(new)} certificates'}?"):
            try:
                add_pins({pin_key(fw): fingerprint for fw, fingerprint in new.items()})
            except OSError as e:
                print(f"Could not save them to {CERTS_PATH} ({e.strerror}) - they're trusted for this run only.")
            for fw, fingerprint in new.items():
                fw.pin(fingerprint)
        else:
            for fw in new:
                stop(fw, SKIPPED, "its certificate wasn't trusted - nothing sent")
    return [fw for fw in firewalls if fw not in stopped]
