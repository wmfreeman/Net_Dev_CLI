"""Connecting to firewalls, keeping their sessions alive, and disconnecting."""

import contextlib
import threading
import time

import requests

from net_dev_cli.state import ACTIVITY, CONNECTION, CREDENTIALS, IdleDisconnect
from net_dev_cli.runlog import log_only
from net_dev_cli.console import print_table
from net_dev_cli.targets import choose_targets
from net_dev_cli.paloalto.api import CONNECT_TIMEOUT, FAIL, Firewall, connection_error_text, ident
from net_dev_cli.paloalto.auth import authenticate, review_inventory
from net_dev_cli.paloalto.menu import MANAGEMENT_MENU

# How often (seconds) the keep-alive worker looks for idle firewalls, and how many pings it sends
# at once
KEEPALIVE_WAKE = 10
KEEPALIVE_PARALLEL = 16


class KeepAlive:
    """Keep-alive worker: a background thread that, every keepalive_interval seconds, polls every
    authenticated firewall in parallel with show system info, and disconnects the session after
    app_idle_timeout of no activity.

    For a remote (RADIUS) admin, PAN-OS ties the API key to an admin session, which the
    firewall's admin idle timeout ends. After that the key is refused ('Credential Expired'), or
    the next call logs the admin in again with a new MFA push. Polling keeps those sessions open,
    so you authenticate (and approve MFA) once, and stay connected until you disconnect or go idle.

    It starts before authentication, so each firewall is polled as soon as its key works, and
    stops at Disconnect. Every thread is a daemon, so none can outlive the tool.
    Each poll runs in its own short-lived thread, so a firewall that doesn't answer never delays the
    others; a firewall is never polled twice at once, nor while another request to it is in flight.
    A poll that fails is never repeated (see Firewall.keep_alive), so a lapsed session can't turn
    into a stream of MFA pushes.
    """

    def __init__(self, firewalls, interval, idle_timeout=0):
        self.firewalls = firewalls
        self.interval = interval
        # Seconds of no activity before the session is disconnected; 0 never disconnects
        self.idle_timeout = idle_timeout
        self.next_poll = time.monotonic() + interval
        self.stopped = threading.Event()
        self.in_flight = set()
        self.in_flight_lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(KEEPALIVE_PARALLEL)
        self.error = None
        self.thread = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()

    def stop(self, wait=CONNECT_TIMEOUT):
        """Stop polling. Polls already sent finish on their own (Firewall.logout waits for them)."""
        self.stopped.set()
        if self.thread and self.thread.is_alive() and self.thread is not threading.current_thread():
            self.thread.join(timeout=wait)

    def start(self):
        if self.interval or self.idle_timeout:
            self.thread = threading.Thread(target=self.run, name='keep-alive', daemon=True)
            self.thread.start()

    def check(self):
        """Restart the worker if it has died. Returns a message saying so, or None if it's running."""
        if (not (self.interval or self.idle_timeout) or self.stopped.is_set()
                or (self.thread and self.thread.is_alive())):
            return None
        reason = self.error or 'unknown reason'
        self.error = None
        self.start()
        return f"The keep-alive worker stopped ({reason}) and has been restarted."

    def run(self):
        try:
            # Wakes every few seconds; polls are sent once every interval
            while not self.stopped.wait(min(self.interval or KEEPALIVE_WAKE, KEEPALIVE_WAKE)):
                self.tick()
        except BaseException as e:
            self.error = f"{type(e).__name__}: {e}"

    def tick(self):
        now = time.monotonic()
        if self.idle_timeout and not ACTIVITY.held and now - ACTIVITY.last >= self.idle_timeout:
            self.disconnect()
            return
        if not self.interval or now < self.next_poll:
            return
        self.next_poll = now + self.interval
        for fw in self.firewalls:
            if self.stopped.is_set():
                return
            if not fw.authenticated or fw.keepalive_stopped:
                continue
            with self.in_flight_lock:
                if fw in self.in_flight:
                    continue
                if not self.slots.acquire(blocking=False):
                    return  # all slots busy; the rest are polled next time
                self.in_flight.add(fw)
            threading.Thread(target=self.ping, args=(fw,), name=f"keep-alive {fw.name}", daemon=True).start()

    def disconnect(self):
        """The application idle timeout: Disconnect (log out of every firewall, clear the keys and
        the password), and make the next prompt return to the Main Menu."""
        self.stopped.set()
        ACTIVITY.disconnected.set()
        minutes = self.idle_timeout / 60
        print(f"\n\nNo activity for {minutes:g} minute(s) - disconnecting.")
        disconnect('application idle timeout')
        print("Press Enter to return to the Main Menu.")

    def ping(self, fw):
        try:
            fw.keep_alive()
        except Exception:
            # One bad reply must never stop the keep-alive; the next real call reports any problem
            pass
        finally:
            with self.in_flight_lock:
                self.in_flight.discard(fw)
            self.slots.release()


# Logouts sent at once by Disconnect
LOGOUT_PARALLEL = 32


def disconnect(reason, timeout=None, wait=None, quiet=False):
    """Disconnect: stop the keep-alive, log out of every firewall that holds a key (Firewall.logout,
    all at once), clear the keys and the password, and report each firewall. The same operation
    whatever starts it - the Disconnect option, Exit, Ctrl+C, an error, the idle timeout, or
    closing the window (quiet: the console may be gone, so the report goes to the run log only).
    Does nothing when nothing is connected; safe to call from any thread."""
    from concurrent.futures import ThreadPoolExecutor
    with CONNECTION.lock:
        firewalls, keepalive = CONNECTION.firewalls, CONNECTION.keepalive
        CONNECTION.firewalls, CONNECTION.keepalive = [], None
    if not firewalls:
        CREDENTIALS.clear()
        return
    say = log_only if quiet else print
    # Stopped first: a poll after the logout would log the admin back in
    if keepalive:
        keepalive.stop()
    holding = [fw for fw in firewalls if fw.authenticated]
    logout = (CONNECTION.config or {}).get('logout_on_disconnect', True)
    outcomes = {}
    if holding and logout:
        with contextlib.suppress(OSError):
            say(f"\nDisconnecting ({reason}) - logging out of {len(holding)} firewall(s)...")
        with ThreadPoolExecutor(max_workers=min(len(holding), LOGOUT_PARALLEL)) as pool:
            futures = {fw: pool.submit(fw.logout, timeout, wait) for fw in holding}
        outcomes = {fw: future.exception() for fw, future in futures.items()}
    elif holding:
        with contextlib.suppress(OSError):
            say(f"\nDisconnecting ({reason}) - logout_on_disconnect is off, so {len(holding)} firewall(s) aren't "
                f"logged out; their keys are cleared.")
    CREDENTIALS.clear()
    for fw in firewalls:
        fw.close()
    rows = []
    for fw in firewalls:
        if fw in outcomes:
            error = outcomes[fw]
            if error is None:
                result, detail = 'Logged out', f"admin sessions for {fw.username} ended"
            else:
                text = connection_error_text(error) if isinstance(error, requests.RequestException) else str(error)
                result, detail = FAIL, f"{text} - the session ends at the firewall's idle timeout"
        elif fw in holding:
            result, detail = 'Key cleared', ("not logged out (logout_on_disconnect is off) - the session ends at "
                                             "the firewall's idle timeout")
        elif fw.username:
            result, detail = '-', f"no key held ({fw.auth_reason or 'session already ended'})"
        else:
            continue
        rows.append({**ident(fw), 'Logout': result, 'Detail': detail})
    try:
        if rows:
            if quiet:
                for row in rows:
                    log_only(f"  #{row['#']} {row['Firewall']}: {row['Logout']} - {row['Detail']}")
            else:
                print()
                print_table(rows)
        say("Disconnected - API keys and password cleared from memory.")
    except OSError:
        pass


def connect(config):
    """Main Menu option 1: pick firewalls and authenticate them, then back to the Main Menu (Manage
    Devices opens their menu). Firewalls already connected stay connected and the new ones join
    them; one already in the session isn't added twice (one without a key is authenticated again)."""
    CONNECTION.config = config
    targets = choose_targets(config)
    if not targets:
        return
    existing = {fw.host.lower(): fw for fw in CONNECTION.firewalls}
    new, again = [], []
    for target in targets:
        fw = existing.get(target['host'].lower())
        if fw is None:
            new.append(Firewall(target, config))
        elif fw.authenticated:
            print(f"{fw} is already connected.")
        elif fw not in again:
            again.append(fw)
    # Numbered on from the firewalls already connected, so every number in the session is unique
    start = max((fw.number for fw in CONNECTION.firewalls), default=0)
    for offset, fw in enumerate(new, 1):
        fw.number = start + offset
    if new or again:
        if not CONNECTION.firewalls:
            ACTIVITY.disconnected.clear()
            ACTIVITY.touch()
        CONNECTION.firewalls.extend(new)
        if CONNECTION.keepalive is None:
            # Running from the start, so each firewall is kept alive as soon as its key works, while
            # the rest are still being authenticated. It polls CONNECTION.firewalls, new ones included.
            CONNECTION.keepalive = KeepAlive(CONNECTION.firewalls, config['keepalive_interval'],
                                             config['app_idle_timeout'] * 60)
            CONNECTION.keepalive.start()
        try:
            authenticate(again + new, config)
            review_inventory(CONNECTION.firewalls)
        except IdleDisconnect:
            print("Disconnected by the application idle timeout - back to the Main Menu.")
            ACTIVITY.disconnected.clear()
            return
        if not CONNECTION.connected:
            print("\nNo firewall authenticated.")
            disconnect('no firewall authenticated')
            return
    print(f"\n{CONNECTION.connected} firewall(s) connected - Manage Devices opens {MANAGEMENT_MENU}.")
