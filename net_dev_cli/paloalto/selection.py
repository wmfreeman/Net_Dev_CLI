"""Choosing the connected firewalls an action runs on, and listing the ones left out."""

from net_dev_cli.console import pick
from net_dev_cli.paloalto.api import SKIPPED, ident


class Selection(list):
    """The firewalls picked for an action, plus .skipped: the ones left out because they aren't
    authenticated, so the action can report them."""

    def __init__(self, picked, skipped=()):
        super().__init__(picked)
        self.skipped = list(skipped)


def skipped_text(fw):
    return f"SKIPPED - not authenticated ({fw.auth_result or 'not tried'})"


def print_skipped(firewalls):
    """One line under a listing table naming the firewalls it skipped."""
    skipped = getattr(firewalls, 'skipped', [])
    if skipped:
        print(f"\nSkipped - not authenticated: {', '.join(str(fw) for fw in skipped)}")


def skipped_rows(firewalls, column):
    """Table rows for the firewalls an action skipped, with the reason in column - or, for a results
    table (column 'Result'), SKIPPED with the reason under Detail."""
    if column == 'Result':
        return [{**ident(fw), 'Result': SKIPPED, 'Detail': f"not authenticated ({fw.auth_result or 'not tried'})"}
                for fw in getattr(firewalls, 'skipped', [])]
    return [{**ident(fw), column: skipped_text(fw)}
            for fw in getattr(firewalls, 'skipped', [])]


def select_firewalls(label, firewalls, need_key=True, blank_means_all=True):
    """List every firewall by number and let the user pick the ones to act on.

    Only firewalls with an API key can be picked - or, when need_key is False (retrying
    authentication), only those without one. Firewalls without a key are always reported as
    skipped, with their reason, and returned in .skipped. Skips the question when just one can
    be picked.
    """
    choices = {fw.number: fw for fw in firewalls if fw.authenticated == need_key}
    unusable = [fw for fw in firewalls if fw.number not in choices]
    skipped = unusable if need_key else []
    if skipped:
        print(f"\nSkipped - not authenticated ({len(skipped)}):")
        for fw in skipped:
            print(f"  {fw}: {fw.auth_result or 'not tried'} - {fw.auth_reason or 'no API key'}")
    if len(choices) <= 1:
        return Selection(choices.values(), skipped)
    reason = 'not authenticated' if need_key else 'already authenticated'
    blocked = {fw.number: reason for fw in unusable}
    print()
    for fw in firewalls:
        print(f"  {fw}" + (f"  ({reason})" if fw.number in blocked else ''))
    return Selection(pick(label, choices, blocked, blank_means_all), skipped)
