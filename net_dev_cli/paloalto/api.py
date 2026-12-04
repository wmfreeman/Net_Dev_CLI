"""The PAN-OS XML API: a Firewall and the requests sent to it, and reading the replies."""

import re
import threading
import time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

import requests

from net_dev_cli.paths import CERTS_PATH, config_folder
from net_dev_cli.state import ACTIVITY
from net_dev_cli.hosts import DEFAULT_PORT
from net_dev_cli.devices import DEVICES

CONNECT_TIMEOUT = 10

# '2026/10/28 15:43:39 PDT' -> 2026-10-28
DATE_PATTERN = re.compile(r'(\d{4})[/-](\d{2})[/-](\d{2})')

# Updatable content: menu label -> (<request> path, show system info version field).
# 'check' fetches the release list from Palo Alto; 'info' returns the firewall's cached copy.
CONTENT_TYPES = {
    'Apps & Threats': (('content', 'upgrade'), 'app-version'),
    'Antivirus': (('anti-virus', 'upgrade'), 'av-version'),
    'WildFire': (('wildfire', 'upgrade'), 'wildfire-version'),
    'GP Client': (('global-protect-client', 'software'), 'global-protect-client-package-version'),
}

PANOS = 'PAN-OS'
PANOS_REQUEST = ('system', 'software')

PASS, FAIL, SKIPPED, EXPIRED = 'PASS', 'FAIL', 'SKIPPED', 'EXPIRED'
# Errors that mean the firewall has ended the session behind an API key, e.g.
# 'Credential Expired: LUFR...YUE9 has expired.' after the admin idle timeout
SESSION_ENDED = re.compile(r'credential expired|has expired|session timed out', re.IGNORECASE)
# Read-only call the keep-alive sends to firewalls that have been idle (the same call that
# confirms each key at authentication)
KEEPALIVE_CMD = '<show><system><info></info></system></show>'

# Running jobs: nothing that changes a firewall (delete, download, install, cache clear)
# starts while it has a job queued or running - started from this tool, the web UI or Panorama
JOBS_ALL_CMD = '<show><jobs><all></all></jobs></show>'
JOB_BUSY_STATUSES = {'ACT': 'running', 'PEND': 'queued'}

# Read-only checks (running jobs, free space, HA state) sent to this many firewalls at once
PRECHECK_PARALLEL = 16

# Free space on each partition (the PAN-OS download safeguards in jobs.py read it)
DISK_SPACE_CMD = '<show><system><disk-space></disk-space></system></show>'

# '8.4G', '413M', '80K', '0' in df output
DISK_SIZE = re.compile(r'^(\d+(?:[.,]\d+)?)([KMGTPE]?)$', re.IGNORECASE)

# Completion point for 'show config saved <name>', which lists the saved snapshots
SAVED_CONFIGS_XPATH = '/operations/show/config/saved'

# HA: this firewall's full HA detail (its own and its peer's: state, serial number, management
# IP, model, versions...). The tool never syncs HA config - that's done by hand on the firewall.
HA_STATE_CMD = '<show><high-availability><all></all></high-availability></show>'

# system info field -> data column
SYSTEM_DATA_FIELDS = {
    'hostname': 'hostname', 'serial': 'serial', 'ip-address': 'mgmt_ip', 'model': 'model',
    'family': 'family', 'vm-license': 'vm_license', 'sw-version': 'sw_version',
    'app-version': 'app_version', 'threat-version': 'threat_version', 'av-version': 'av_version',
    'wildfire-version': 'wildfire_version', 'url-filtering-version': 'url_version',
}


def request_cmd(path, action):
    """'<request><content><upgrade><check></check></upgrade></content></request>' from (('content', 'upgrade'), 'check')."""
    outer, inner = path
    return f"<request><{outer}><{inner}><{action}></{action}></{inner}></{outer}></request>"


def short_date(text):
    match = DATE_PATTERN.search(text or '')
    return '-'.join(match.groups()) if match else '-'


def version_key(version):
    """Sort key for PAN-OS, content and GP versions: '9165-10321', '11.2.7-h8' and '6.2.8-c263' all work."""
    return tuple(int(n) for n in re.findall(r'\d+', version))


class PanError(Exception):
    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


def parse_response(response):
    """Return the <response> element, or raise PanError with the firewall's message."""
    if response.is_redirect:
        raise PanError(f"HTTP {response.status_code} redirect to {response.headers.get('Location')} "
                       f"- not followed", response.status_code)
    try:
        root = ET.fromstring(response.content)
    except ET.ParseError:
        raise PanError(f"HTTP {response.status_code}, response was not XML", response.status_code)
    if root.get('status') != 'success':
        messages = [' '.join(''.join(m.itertext()).split()) for m in root.iter('msg')]
        message = '; '.join(m for m in messages if m) or f"HTTP {response.status_code}"
        raise PanError(message, response.status_code)
    return root


class PinnedAdapter(requests.adapters.HTTPAdapter):
    """Accepts only the one certificate whose SHA-256 is fingerprint. urllib3 checks it during the TLS
    handshake of every connection - direct or through a proxy - before the request (credentials
    included) is sent, so a different certificate gets nothing."""

    def __init__(self, fingerprint, **kwargs):
        # Set first: HTTPAdapter.__init__ calls init_poolmanager
        self.fingerprint = fingerprint
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs['assert_fingerprint'] = self.fingerprint
        super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        proxy_kwargs['assert_fingerprint'] = self.fingerprint
        return super().proxy_manager_for(proxy, **proxy_kwargs)


class Firewall:
    """One firewall's XML API session. Its API key lives only in this object's headers."""

    def __init__(self, target, config):
        self.number = target['number']
        self.host = target['host']
        # Shown in the Firewall column: the IP connected to (given, or looked up for a hostname)
        address = target.get('address')
        port = target.get('port', DEFAULT_PORT)
        self.port = port
        if address and address != '-':
            self.ip = address
            self.name = address if port == DEFAULT_PORT else f"{address}:{port}"
        else:
            self.ip = self.host.rsplit(':', 1)[0] if self.host.count(':') == 1 else self.host
            self.name = target['entry']
        # What the data file (or the device database) already knows about this firewall - matched by
        # the target row itself, or by its IP or hostname. Checked against what it reports.
        self.known = dict(target.get('known') or DEVICES.match(ip=self.ip, hostname=target.get('name')) or {})
        # The hostname the target list gave (or the data file knows): checked against the firewall's
        # own once connected
        self.expected_hostname = target.get('name') or self.known.get('hostname') or None
        self.url = f"https://{self.host}/api/"
        self.timeout = (CONNECT_TIMEOUT, config['request_timeout'])
        self.keygen_timeout = (CONNECT_TIMEOUT, config['keygen_timeout'])
        self.check_timeout = (CONNECT_TIMEOUT, config['check_timeout'])
        self.job_timeout = config['job_timeout']
        # How long a download or install waits for this firewall's running jobs (run_jobs)
        self.queue_timeout = config.get('queue_timeout', 0)
        self.poll_interval = config['job_poll_interval']
        self.session = requests.Session()
        # A CA bundle path in verify_ssl is relative to the tool's folder, as Settings checks it - not to
        # the folder the tool was started from
        verify = config['verify_ssl']
        self.session.verify = str(config_folder(verify)) if isinstance(verify, str) else verify
        # Exactly one attempt per call: a retried keygen would send another MFA push
        self.session.mount('https://', requests.adapters.HTTPAdapter(max_retries=0))
        # With verify_ssl false, nothing is sent until the firewall's certificate is pinned
        # (check_certificates, pin): its SHA-256, checked on every connection after that
        self.needs_pin = config['verify_ssl'] is False
        self.fingerprint = None
        self.auth_result = None
        self.auth_reason = ''
        # The admin whose key this is: Disconnect logs that admin's sessions out (logout)
        self.username = None
        # Latest update check per kind (content type or PAN-OS): list of releases, used by the
        # install and download options
        self.updates = {}
        # Name of the config snapshot saved this session, if any
        self.snapshot = None
        # From show system info at authentication: used to name downloads, label the firewall
        # everywhere and match HA peers
        self.hostname = None
        self.serial = None
        # Every show system info value kept, by data file column (SYSTEM_DATA_FIELDS)
        self.system = {}
        self.mgmt_ip = None
        self.model = None
        self.sw_version = None
        # Differences between the target list and what the firewall reported, and HA pairing
        # problems, found at authentication (review_inventory)
        self.notes = []
        # Its HA peer, when that's in this session's list (correlate_ha)
        self.peer = None
        # HA state (parse_ha), read at authentication and by Run Health Check; None if it couldn't be read
        self.ha = None
        # One request at a time, shared with the keep-alive thread; last_used is when the
        # firewall last heard from this session
        self.lock = threading.Lock()
        self.last_used = time.monotonic()
        # Why keep-alive polls to this firewall stopped (a poll failed), or None. Cleared once a
        # real request gets a reply.
        self.keepalive_stopped = None
        # Why this session's PAN-OS download to it failed in a way that points at the firewall (a
        # corrupt image, or its management stopping), or didn't get an answer. A later download asks
        # before trying it again.
        self.download_failure = None

    def __str__(self):
        name = self.hostname or self.expected_hostname
        if name and name != self.name:
            return f"#{self.number} {name} ({self.name})"
        return f"#{self.number} {self.name}"

    @property
    def authenticated(self):
        return 'X-PAN-KEY' in self.session.headers

    def _post(self, data, timeout):
        """One POST to the API - every request the tool sends goes through here, the caller holding
        self.lock. Redirects aren't followed: that would re-send the request (and the credentials, for
        a keygen) somewhere else.

        verify is passed on every call, not just set on the session: if REQUESTS_CA_BUNDLE or
        CURL_CA_BUNDLE is set in the environment (often the case behind a TLS-inspecting proxy),
        requests uses that bundle in place of the session's setting (psf/requests#3829). verify_ssl
        false - and the certificate pinning that goes with it - would then turn into a CA check that
        every self-signed firewall fails, and a CA bundle named in verify_ssl would be ignored."""
        return self.session.post(self.url, data=data, timeout=timeout, allow_redirects=False,
                                 verify=self.session.verify)

    def keygen(self, username, password):
        self.check_pinned()
        with self.lock:
            self.forget_key()
            # Credentials go in the POST body so they never land in a URL, proxy log or access log.
            # Redirects aren't followed: that would re-send them, and trigger another MFA push.
            response = self._post({'type': 'keygen', 'user': username, 'password': password},
                                  self.keygen_timeout)
            self.last_used = time.monotonic()
        ACTIVITY.touch()
        self.keepalive_stopped = None
        key = parse_response(response).findtext('result/key')
        if not key:
            raise PanError('keygen succeeded but returned no key')
        self.session.headers['X-PAN-KEY'] = key
        self.username = username

    def send(self, data, timeout=None):
        """Send one API request with the key and return the raw HTTP response."""
        if not self.authenticated:
            raise PanError(f"not authenticated - {self.auth_reason or 'no API key'}")
        self.check_pinned()
        ACTIVITY.touch()
        with self.lock:
            response = self._post(data, timeout or self.timeout)
            self.last_used = time.monotonic()
        # A long request counts as activity for as long as it runs
        ACTIVITY.touch()
        # The firewall answered, so polling can start again
        self.keepalive_stopped = None
        return response

    def parse(self, response):
        """The <response> element of a reply. A reply saying the session has ended drops the key."""
        try:
            return parse_response(response)
        except PanError as e:
            if SESSION_ENDED.search(str(e)):
                self.session_ended(e)
            raise

    def post(self, data, timeout=None):
        """Send one API request with the key and return the <response> element."""
        return self.parse(self.send(data, timeout))

    def op(self, cmd, timeout=None):
        # A malformed command is a bug in this tool; catch it here rather than send it. The tool never
        # builds one with a declaration, DOCTYPE or comment, so one that has them isn't sent either.
        if '<!' in cmd or '<?' in cmd:
            raise PanError(f"tool error - this command has an XML declaration or DOCTYPE, so it wasn't sent: {cmd}")
        try:
            ET.fromstring(cmd)
        except ET.ParseError as e:
            raise PanError(f"tool error - this command isn't valid XML ({e}), so it wasn't sent: {cmd}")
        return self.post({'type': 'op', 'cmd': cmd}, timeout).find('result')

    def export(self, category, timeout=None):
        """A type=export download, e.g. category=device-state. Returns the file's bytes. Raises
        PanError if the firewall replies with an XML message instead of a file."""
        response = self.send({'type': 'export', 'category': category}, timeout or self.check_timeout)
        body = response.content
        if response.is_redirect or response.status_code != 200 or body.lstrip()[:9] == b'<response':
            self.parse(response)
            raise PanError(f"the firewall sent a message instead of a file: {message_text(ET.fromstring(body))}")
        if not body:
            raise PanError('the firewall sent an empty file')
        return body

    def read_ha(self):
        """Read the firewall's HA state into self.ha (see parse_ha) and return it."""
        self.ha = parse_ha(self.op(HA_STATE_CMD))
        return self.ha

    def saved_snapshots(self):
        """Names of the configuration snapshots saved on the firewall - the list the CLI offers
        for 'show config saved <Tab>', read with the XML API's complete action."""
        errors = []
        for request_type in ('op', 'config'):
            try:
                root = self.post({'type': request_type, 'action': 'complete', 'xpath': SAVED_CONFIGS_XPATH})
            except PanError as e:
                if not self.authenticated:
                    raise
                errors.append(f"type={request_type}: {e}")
                continue
            names = [e.get('value') for e in root.iter() if e.get('value')]
            if not names:
                # Shown so an unexpected reply format can be spotted and handled
                reply = ' '.join(ET.tostring(root, encoding='unicode').split())
                raise PanError(f"no snapshots listed - the firewall replied {reply[:300]}")
            return names
        raise PanError(f"could not list snapshots ({'; '.join(errors)})")

    def keep_alive(self):
        """Send one keep-alive poll, unless another request is in flight (which keeps the session
        open by itself). Nothing is printed or logged, and it doesn't count as activity for the
        application idle timeout.

        A poll that fails is never repeated, because a lapsed session makes the firewall log the
        admin in again - an MFA push - on every call:
        - refused (Credential Expired, Invalid Credential, HTTP 403): the key is dropped and the
          firewall marked EXPIRED, for Retry Authentication;
        - anything else, including no reply in time (a busy management plane, or an MFA push
          waiting): polls to it stop until a real request gets a reply. The key is kept, so a slow
          firewall doesn't lose its session, or the jobs being watched on it.
        """
        if not self.authenticated or self.keepalive_stopped or not self.lock.acquire(blocking=False):
            return
        try:
            response = self._post({'type': 'op', 'cmd': KEEPALIVE_CMD}, self.timeout)
            self.last_used = time.monotonic()
        except requests.ReadTimeout:
            self.keepalive_stopped = (f"no reply to a poll within {self.timeout[1]}s - the firewall may be "
                                      f"busy, or waiting on an MFA push")
            return
        except requests.RequestException as e:
            self.keepalive_stopped = connection_error_text(e)
            return
        finally:
            self.lock.release()
        try:
            parse_response(response)
        except PanError as e:
            if SESSION_ENDED.search(str(e)) or is_rejection(e):
                self.session_ended(e)
            else:
                self.keepalive_stopped = str(e)

    def session_ended(self, error):
        """The firewall ended the admin session behind the key (idle timeout, key lifetime, or
        Expire All API Keys). The key won't work again, so drop it and mark the firewall for
        Retry authentication."""
        self.forget_key()
        self.auth_result = EXPIRED
        self.auth_reason = f"session ended on the firewall ({error}) - use Retry authentication"

    def system_info(self, timeout=None):
        system = self.op('<show><system><info></info></system></show>', timeout).find('system')
        if system is None:
            raise PanError('show system info returned no <system> element')
        return system

    def releases(self, cmd, timeout=None):
        """Run a check/info command and return its release list, newest first.

        Each release is a dict of the entry's fields (version, released-on, downloaded,
        current, ...). Works for content updates and software (PAN-OS, GP client) lists.
        """
        result = self.op(cmd, timeout)
        if result is None:
            return []
        releases = [{child.tag: (child.text or '').strip() for child in entry}
                    for entry in result.iter('entry') if entry.find('version') is not None]
        return sorted(releases, key=lambda r: version_key(r['version']), reverse=True)

    @staticmethod
    def request_path(kind):
        return PANOS_REQUEST if kind == PANOS else CONTENT_TYPES[kind][0]

    def check_updates(self, kind):
        """Ask the firewall to fetch the current release list for PAN-OS or one content type from Palo Alto."""
        releases = self.releases(request_cmd(self.request_path(kind), 'check'), self.check_timeout)
        self.updates[kind] = merge_duplicates(releases) if kind == PANOS else releases
        return self.updates[kind]

    def cached_releases(self, kind):
        """The firewall's copy of the release list from its last check. Doesn't contact Palo Alto."""
        releases = self.releases(request_cmd(self.request_path(kind), 'info'))
        return merge_duplicates(releases) if kind == PANOS else releases

    def running_jobs(self):
        """The jobs queued or running on the firewall, newest first: [(id, type, status)], status
        being ACT (running) or PEND (queued). Includes jobs started outside this tool."""
        result = self.op(JOBS_ALL_CMD)
        jobs = []
        for job in result.iter('job') if result is not None else ():
            status = (job.findtext('status') or '').strip().upper()
            if status in JOB_BUSY_STATUSES:
                jobs.append(((job.findtext('id') or '').strip(), (job.findtext('type') or '').strip() or 'job', status))
        return sorted(jobs, key=lambda job: int(job[0]) if job[0].isdigit() else 0, reverse=True)

    def disk_space(self):
        """{mount point: free MB} from show system disk-space."""
        result = self.op(DISK_SPACE_CMD)
        return parse_disk_space(''.join(result.itertext()) if result is not None else '')

    def panos_release_date(self, version):
        """Release date of a PAN-OS version. Empty until a software check has been run on the firewall."""
        for release in self.cached_releases(PANOS):
            if release['version'] == version:
                return release.get('released-on')
        return None

    def confirm_key(self):
        """Make the first call with the new key.

        PAN-OS logs a remote (RADIUS) admin in again the first time a new key is used, which
        sends a second MFA push. Doing it here keeps both pushes in the authentication stage;
        later calls reuse that login and don't push. The reply's hostname and serial number are kept.
        """
        system = self.system_info(timeout=self.keygen_timeout)
        self.system = {column: (system.findtext(tag) or '').strip() for tag, column in SYSTEM_DATA_FIELDS.items()}
        self.system = {column: value for column, value in self.system.items() if value}
        self.hostname = self.system.get('hostname')
        self.serial = self.system.get('serial')
        self.mgmt_ip = self.system.get('mgmt_ip')
        self.model = self.system.get('model')
        self.sw_version = self.system.get('sw_version')

    def logout(self, timeout=None, wait=None):
        """End this admin's sessions on the firewall (delete admin-sessions), then drop the key.

        PAN-OS has no logout for a single API session, so this ends every session the admin has on
        the firewall - the web UI and SSH included. wait is how long to wait for a request already
        in flight (None waits for it). The key is dropped whatever the outcome; raises PanError or
        requests.RequestException if the firewall didn't confirm it.
        """
        cmd = (f"<delete><admin-sessions><username>{escape(self.username or '')}</username>"
               f"</admin-sessions></delete>")
        ET.fromstring(cmd)
        if not self.lock.acquire(timeout=-1 if wait is None else wait):
            self.forget_key()
            raise PanError("another request to it was still running")
        try:
            response = self._post({'type': 'op', 'cmd': cmd},
                                  (min(CONNECT_TIMEOUT, timeout), timeout) if timeout else self.timeout)
            self.last_used = time.monotonic()
        finally:
            self.forget_key()
            self.lock.release()
        try:
            parse_response(response)
        except PanError as e:
            # The delete can end the session it arrived on before the reply is written
            if not SESSION_ENDED.search(str(e)):
                raise

    def forget_key(self):
        self.session.headers.pop('X-PAN-KEY', None)

    def pin(self, fingerprint):
        """Accept only this certificate (SHA-256, hex) from now on, checked during every TLS handshake."""
        self.session.mount('https://', PinnedAdapter(fingerprint, max_retries=0))
        self.fingerprint = fingerprint

    def check_pinned(self):
        """With verify_ssl false, refuse to send anything before the certificate is pinned."""
        if self.needs_pin and not self.fingerprint:
            raise PanError("its certificate hasn't been checked - nothing sent")

    def close(self):
        self.forget_key()
        self.session.close()


def ident(fw):
    """The first columns of every per-firewall table: number, the IP connected to, and the hostname
    (the firewall's own once connected, else the one the target list gave)."""
    return {'#': str(fw.number), 'Firewall': fw.name, 'Hostname': fw.hostname or fw.expected_hostname or '-'}


def connection_error_text(error):
    """The OS-level reason from a requests error, without urllib3's pool and retry wrapping."""
    if 'Fingerprints did not match' in str(error):
        # PinnedAdapter refused the connection during the TLS handshake, before anything was sent
        return (f"its certificate isn't the one trusted for it in {CERTS_PATH.name} - possible interception, "
                f"nothing sent")
    match = re.search(r"\[(?:WinError|Errno) -?\d+\] ([^'\")]+)", str(error))
    return match.group(1).strip() if match else str(error)




# <local-info> / <peer-info> fields read from show high-availability all
HA_UNIT_FIELDS = {
    'state': 'state', 'serial': 'serial-num', 'mgmt_ip': 'mgmt-ip', 'conn': 'conn-status',
    'model': 'model', 'priority': 'priority',
    'PAN-OS': 'build-rel', 'Apps & Threats': 'app-version', 'Antivirus': 'av-version',
}


def parse_ha(result):
    """The parts of a show high-availability all (or state) reply the tool uses:
    {'enabled', 'mode', 'local': {...}, 'peer': {...}, 'running_sync'}. 'local' and 'peer' hold
    each unit's state, serial number, management IP and versions (HA_UNIT_FIELDS), plus every
    other single value the firewall reports for that unit under 'all' (model, priority, HA1
    address...), keyed by its tag."""
    if result is None or (result.findtext('enabled') or '').strip().lower() != 'yes':
        return {'enabled': False}
    group = result.find('group')
    if group is None:
        group = result

    def unit(element):
        if element is None:
            return {}
        values = {key: (element.findtext(tag) or '').strip() for key, tag in HA_UNIT_FIELDS.items()}
        values['state'] = values['state'].lower()
        # '10.0.0.1/24' -> '10.0.0.1'
        values['mgmt_ip'] = values['mgmt_ip'].split('/')[0]
        values['all'] = {child.tag: (child.text or '').strip() for child in element
                         if len(child) == 0 and (child.text or '').strip()}
        return values

    local = group.find('local-info')
    return {
        'enabled': True,
        'mode': (group.findtext('mode') or (local.findtext('mode') if local is not None else '') or '').strip(),
        'local': unit(local),
        'peer': unit(group.find('peer-info')),
        'running_sync': (group.findtext('running-sync') or '').strip().lower(),
    }


def is_rejection(error):
    return isinstance(error, PanError) and (
        error.status_code == 403 or 'invalid credential' in str(error).lower())


def message_text(element):
    return ' '.join(''.join(element.itertext()).split()) if element is not None else ''


def merge_duplicates(releases):
    """One entry per version. A firewall can list a PAN-OS version more than once; the entry kept
    is downloaded, current or previous if any of its listings is, so each version is acted on once."""
    merged = {}
    for release in releases:
        kept = merged.get(release['version'])
        if kept is None:
            merged[release['version']] = dict(release)
            continue
        for flag in ('downloaded', 'current', 'previous'):
            if release.get(flag) == 'yes':
                kept[flag] = 'yes'
    return list(merged.values())


def disk_mb(text):
    """'8.4G' -> 8601.6, '413M' -> 413, '80K' -> 0.08; None if it isn't a df size."""
    match = DISK_SIZE.match(text)
    if not match:
        return None
    power = 'KMGTPE'.find(match[2].upper()) if match[2] else -1
    return float(match[1].replace(',', '.')) * 1024 ** power / 1024


def parse_disk_space(text):
    """{mount point: {'used': MB, 'free': MB}} from df -h output. Works when df wraps a long device
    name onto a line of its own: each row is found by its Use% column, with Used and Avail before it
    and the mount after."""
    tokens = text.split()
    disks = {}
    for i, token in enumerate(tokens[2:-1], 2):
        if token.endswith('%') and tokens[i + 1].startswith('/'):
            used, free = disk_mb(tokens[i - 2]), disk_mb(tokens[i - 1])
            if used is not None and free is not None:
                disks[tokens[i + 1]] = {'used': used, 'free': free}
    return disks


def parallel(function, firewalls):
    """function(fw) for each firewall, PRECHECK_PARALLEL at a time - for read-only checks. Returns
    {fw: result, or the exception it raised}, in the order given."""
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=PRECHECK_PARALLEL) as pool:
        futures = {fw: pool.submit(function, fw) for fw in firewalls}
    results = {}
    for fw, future in futures.items():
        try:
            results[fw] = future.result()
        except Exception as e:
            results[fw] = e
    return results
