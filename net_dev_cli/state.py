"""What a run of the tool shares: activity for the idle timeout, the credentials kept for SSH, and
the connected firewalls."""

import contextlib
import threading
import time


class IdleDisconnect(Exception):
    """Raised at the next prompt after the application idle timeout has disconnected the session."""


class Activity:
    """When the user or the tool last did something: an answer typed at a prompt, or a request
    sent to a firewall. Keep-alive polls don't count. Drives app_idle_timeout."""

    def __init__(self):
        self.last = time.monotonic()
        self.disconnected = threading.Event()
        # Above 0 while something outside the tool's prompts has the user's attention (an SSH
        # session): the idle timeout waits
        self.held = 0

    def touch(self):
        self.last = time.monotonic()

    def check(self):
        """Raise IdleDisconnect if the idle timeout has disconnected the session."""
        if self.disconnected.is_set():
            raise IdleDisconnect()

    @contextlib.contextmanager
    def hold(self):
        """Pause the idle timeout for the duration, then count its end as activity."""
        self.held += 1
        try:
            yield
        finally:
            self.held -= 1
            self.touch()


ACTIVITY = Activity()


class Credentials:
    """The username and password from Authentication, kept in memory for Connect via SSH until the
    Disconnect (the Disconnect option, Exit, or the idle timeout). Never logged or written anywhere.

    The password is only kept once a firewall has accepted it, and SSH only fills it in for the
    firewalls that did (accepted) - a firewall that rejected or skipped the login gets no attempt
    with it, so it can't count towards an account lockout.
    """

    def __init__(self):
        self.clear()

    def clear(self):
        self.username = None
        self.password = None
        self.accepted = set()

    def keep(self, username, password, accepted):
        """After an Authentication: accepted lists the firewalls whose keygen took this password."""
        if not accepted:
            if self.password is None:
                self.username = username
            return
        if (username, password) != (self.username, self.password):
            # A different login replaces the old one; only the firewalls that took it can use it
            self.username, self.password, self.accepted = username, password, set()
        self.accepted.update(accepted)

    def fills(self, fw):
        return self.password is not None and fw in self.accepted


CREDENTIALS = Credentials()


class Connection:
    """The firewalls connected to, from Connect to Device(s) until Disconnect. Going back to the Main
    Menu leaves them connected (and kept alive); Manage Devices returns to Palo Firewall Management."""

    def __init__(self):
        self.firewalls = []
        self.keepalive = None
        self.lock = threading.Lock()
        # The run's config (the same dict Settings changes), so Disconnect reads logout_on_disconnect
        # as it is when it runs
        self.config = None

    @property
    def connected(self):
        return sum(fw.authenticated for fw in self.firewalls)


CONNECTION = Connection()
