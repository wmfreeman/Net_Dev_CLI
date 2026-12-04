"""Content updates: Install Current Version and Advanced Install."""

from net_dev_cli.console import menu, pick, print_table, stage
from net_dev_cli.paloalto.api import CONTENT_TYPES, ident, version_key
from net_dev_cli.paloalto.versions import check_content_updates
from net_dev_cli.paloalto.jobs import current_release, merge_releases, release_rows, run_plan
from net_dev_cli.paloalto.deletes import clear_content_cache, delete_downloaded


# Install flag for Apps & Threats, as shown by the firewall's API browser (it takes no value)
DISABLE_NEW_APPS = '<disable-new-content></disable-new-content>'


def content_steps(content, release, disable_new_apps=False):
    """Download (unless already downloaded) and install steps for one content release.

    The release is named - its file and version, as the update check listed them - never 'latest',
    which could pick a release published since the check (WildFire's come every few minutes): what's
    installed is what the plan showed. GP Client packages are downloaded and activated by version.
    disable_new_apps sets 'Disable new apps in content update' on an Apps & Threats install.
    """
    outer, inner = CONTENT_TYPES[content][0]
    version = release['version']
    options = DISABLE_NEW_APPS if content == 'Apps & Threats' and disable_new_apps else ''
    if content == 'GP Client':
        download = f"<download><version>{version}</version></download>"
        install = f"<activate><version>{version}</version></activate>"
    else:
        download = f"<download><file>{release.get('filename', '')}</file></download>"
        install = f"<install>{options}<version>{version}</version></install>"
    steps = []
    if release.get('downloaded') != 'yes':
        steps.append((f"download {content} {version}",
                      f"<request><{outer}><{inner}>{download}</{inner}></{outer}></request>"))
    label = f"install {content} {version}"
    if content == 'Apps & Threats':
        label += f" ({new_apps_text(disable_new_apps)})"
    steps.append((label, f"<request><{outer}><{inner}>{install}</{inner}></{outer}></request>"))
    return steps


def step_text(release):
    return 'Download + install' if release.get('downloaded') != 'yes' else 'Install (already downloaded)'


def no_file_to_download(content, release):
    """Whether a release still has to be downloaded, but the update check gave no file name for it
    (GP Client packages are downloaded by version, so they never need one)."""
    return content != 'GP Client' and release.get('downloaded') != 'yes' and not release.get('filename')


def new_apps_text(disable_new_apps):
    return 'new apps disabled' if disable_new_apps else 'new apps enabled'


def ask_new_apps():
    """How to install Apps & Threats: True to disable the new App-IDs in the update, False to
    enable them, None to cancel. No default, so it's always a deliberate choice."""
    print("\nApps & Threats - new App-IDs in this update:")
    print("  1) Disable new apps in content update (they stay disabled until reviewed and enabled)")
    print("  2) Enable new apps (they start matching traffic as soon as the install finishes)")
    chosen = pick('New apps', {1: True, 2: False}, single=True)
    return chosen[0] if chosen else None


def install_current(firewalls, contents):
    """Install the newest release of each checked content type on every checked firewall that's behind.

    Content types go in dependency order (Antivirus needs a recent Apps & Threats), and a
    failure stops that firewall's later steps.
    """
    stage('Install Current Version')
    rows, candidates = [], []
    for content in (c for c in CONTENT_TYPES if c in contents):
        for fw in firewalls:
            releases = fw.updates.get(content)
            current = current_release(releases)
            row = {'Content': content, **ident(fw),
                   'Installed': current['version'] if current else '-', 'Install': '-'}
            if not releases:
                row['Action'] = 'Skip - update check failed'
            elif releases[0].get('current') == 'yes':
                row['Action'] = 'Skip - up to date'
            elif no_file_to_download(content, releases[0]):
                row['Action'] = "Skip - the firewall didn't list a file name to download"
            else:
                candidates.append((content, fw, row, releases[0]))
                row['Install'] = releases[0]['version']
                row['Action'] = step_text(releases[0])
            rows.append(row)

    # Choose which of the content types with an update to install
    pending = list(dict.fromkeys(content for content, *_ in candidates))
    if len(pending) > 1:
        print()
        print_table(rows)
        print()
        for number, content in enumerate(pending, 1):
            count = sum(c == content for c, *_ in candidates)
            print(f"  {number}) {content} ({count} firewall(s))")
        chosen = pick('Install', dict(enumerate(pending, 1)), blank_means_all=False)
        if not chosen:
            print("Nothing installed.")
            return False
        for content, _, row, _ in candidates:
            if content not in chosen:
                row['Install'], row['Action'] = '-', 'Skip - not selected'
        candidates = [candidate for candidate in candidates if candidate[0] in chosen]

    disable_new_apps = False
    if any(content == 'Apps & Threats' for content, *_ in candidates):
        disable_new_apps = ask_new_apps()
        if disable_new_apps is None:
            print("Nothing installed.")
            return False

    plans = {}
    for content, fw, row, release in candidates:
        plans.setdefault(fw, []).extend(content_steps(content, release, disable_new_apps))
        if content == 'Apps & Threats':
            row['Action'] += f" - {new_apps_text(disable_new_apps)}"
    return run_plan(rows, plans, 'Install', firewalls)


def advanced_install(firewalls, contents):
    """Pick one content type and one version from the merged release lists, and install it on every checked firewall."""
    stage('Advanced Installation')
    if len(contents) > 1:
        for number, content in enumerate(contents, 1):
            print(f"  {number}) {content}")
        chosen = pick('Content', dict(enumerate(contents, 1)), single=True)
        if not chosen:
            return False
        content = chosen[0]
    else:
        content = contents[0]

    releases_by_fw = {fw: fw.updates[content] for fw in firewalls if fw.updates.get(content)}
    versions = dict(enumerate(merge_releases(releases_by_fw), 1))
    if not versions:
        print(f"No {content} releases listed - run Check for Updates again.")
        return False
    print(f"\n{content} releases listed by the checked firewalls:")
    print_table(release_rows(versions, len(firewalls)))
    print()
    chosen = pick('Install version', versions, single=True)
    if not chosen:
        return False
    version = chosen[0][0]

    disable_new_apps = False
    if content == 'Apps & Threats':
        disable_new_apps = ask_new_apps()
        if disable_new_apps is None:
            print("Nothing installed.")
            return False

    rows, plans = [], {}
    for fw in firewalls:
        releases = fw.updates.get(content)
        current = current_release(releases)
        release = next((r for r in releases or [] if r['version'] == version), None)
        row = {**ident(fw), 'Installed': current['version'] if current else '-'}
        if not releases:
            row['Action'] = 'Skip - update check failed'
        elif not release:
            row['Action'] = 'Skip - this firewall does not list that version'
        elif release.get('current') == 'yes':
            row['Action'] = 'Skip - already installed'
        elif no_file_to_download(content, release):
            row['Action'] = "Skip - the firewall didn't list a file name to download"
        else:
            plans[fw] = content_steps(content, release, disable_new_apps=disable_new_apps)
            older = current and version_key(version) < version_key(current['version'])
            row['Action'] = step_text(release) + (' - older than installed' if older else '')
            if content == 'Apps & Threats':
                row['Action'] += f" - {new_apps_text(disable_new_apps)}"
        rows.append(row)
    print(f"\nInstall {content} {version}:")
    return run_plan(rows, plans, 'Install', firewalls)


def manage_content_updates(firewalls):
    """Check for Updates first; the install options use that check's firewalls and release lists."""
    checked = None
    while True:
        choice = menu('Manage Content Updates', [
            'Check for Updates',
            'Install Current Version' if checked else None,
            'Advanced Installation' if checked else None,
            'Clear Old Content Cache',
            'Delete Downloaded Content (Apps & Threats) Images',
        ])
        if choice == '1':
            checked = check_content_updates(firewalls) or checked
        elif choice in ('2', '3'):
            installed = (install_current if choice == '2' else advanced_install)(*checked)
            if installed:
                # The release lists no longer show what's installed
                checked = None
                print("\nRun Check for Updates again to see the new versions.")
        elif choice == '4':
            clear_content_cache(firewalls)
        elif choice == '5':
            delete_downloaded(firewalls, 'Apps & Threats')
        else:
            return
