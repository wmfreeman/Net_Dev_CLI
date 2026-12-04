"""The Settings menus: Application Settings, Health Check Thresholds and Revert Settings."""

import datetime
import os

import urllib3
import yaml

from net_dev_cli.paths import CONFIG_PATH
from net_dev_cli.console import confirm, menu, stage
from net_dev_cli.config import (
    CONFIG_BACKUP, SETTING_CATEGORIES, backup_of, edit_setting, load_config, read_jump_hosts,
)
from net_dev_cli.jumphosts import jump_hosts_menu
from net_dev_cli.paloalto.health_thresholds import (
    HEALTH_CATEGORIES, HEALTH_CHECKS, HEALTH_PATH, load_health_checks,
)
from net_dev_cli.paloalto.macros.gate import ALLOWLIST_PATH


def config_text(value):
    """A config.yml value as Revert Settings lists it."""
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, list):
        return ', '.join(map(str, value))
    return '' if value is None else str(value)


def category_menu(config, name, categories=None, path=None):
    """One Settings category: its settings with their current values; picking one opens it."""
    settings = (categories or SETTING_CATEGORIES)[name]
    while True:
        choice = menu(name, [f"{s.key} [{s.show(config.get(s.key))}]" for s in settings])
        if choice == '0':
            return
        edit_setting(config, settings[int(choice) - 1], path)


def settings_menu(config):
    """Main Menu option 7: Application Settings (config.yml) or Health Check Thresholds
    (health_checks.yaml)."""
    while True:
        choice = menu('Settings', ['Application Settings', 'Health Check Thresholds'])
        if choice == '1':
            application_settings(config)
        elif choice == '2':
            health_thresholds()
        else:
            return


def application_settings(config):
    """Settings > Application Settings: every config.yml setting, by category, plus the JumpHosts. Each
    change is written to config.yml straight away; Revert Settings (9) goes back to the copy before the
    last one."""
    names = list(SETTING_CATEGORIES)
    print(f"\nChanges are saved to {CONFIG_PATH} as you make them. The copy before each change is kept as "
          f"{CONFIG_BACKUP.name} - Revert Settings goes back to it.")
    options = names + ['JumpHosts']
    options += [None] * (8 - len(options)) + ['Revert Settings']
    while True:
        choice = menu('Application Settings', options)
        if choice == '0':
            return
        number = int(choice)
        if number <= len(names):
            category_menu(config, names[number - 1])
        elif number == len(names) + 1:
            jump_hosts_menu(config)
        else:
            revert_settings(config)


def health_thresholds():
    """Settings > Health Check Thresholds: one category per health check - its on/off switch and its
    thresholds - written to health_checks.yaml as they change. Revert Thresholds goes back to the
    copy before the last change."""
    health = load_health_checks()
    names = list(HEALTH_CATEGORIES)
    print(f"\nChanges are saved to {HEALTH_PATH} as you make them. The copy before each change is kept as "
          f"{backup_of(HEALTH_PATH).name} - Revert Thresholds goes back to it.")
    while True:
        options = [f"{name} [{'On' if health[f'{key}_enabled'] else 'Off'}]"
                   for name, (key, _) in zip(names, HEALTH_CHECKS)] + ['Revert Thresholds']
        choice = menu('Health Check Thresholds', options)
        if choice == '0':
            return
        number = int(choice)
        if number <= len(names):
            category_menu(health, names[number - 1], HEALTH_CATEGORIES, HEALTH_PATH)
        else:
            revert_settings(health, HEALTH_PATH)


def revert_settings(config, path=None):
    """Application Settings option 9 (or Revert Thresholds, for health_checks.yaml): swap config.yml
    with config.yml.bak (the copy before the last change), after listing what that changes. The
    replaced file becomes the backup, so a revert can be undone the same way. The reverted settings
    are used straight away."""
    path = path or CONFIG_PATH
    backup = backup_of(path)
    app = path == CONFIG_PATH
    stage('Revert Settings' if app else 'Revert Thresholds' if path == HEALTH_PATH else 'Revert Allow List')
    if not backup.exists():
        print(f"There's no previous copy yet - {backup.name} is saved the first time a setting changes.")
        return
    try:
        current_text = path.read_bytes().decode('utf-8')
        backup_text = backup.read_bytes().decode('utf-8')
        current = yaml.safe_load(current_text) or {}
        backup_values = yaml.safe_load(backup_text) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        print(f"Can't read the config files: {getattr(e, 'strerror', None) or e} - nothing changed.")
        return
    changed = sorted(k for k in set(current) | set(backup_values) if current.get(k) != backup_values.get(k))
    if not changed:
        print(f"{backup.name} is the same as {path.name} - nothing to revert.")
        return
    saved = datetime.datetime.fromtimestamp(backup.stat().st_mtime)
    print(f"{backup.name} was saved {saved:%Y-%m-%d %H:%M:%S}. Reverting changes:")
    for key in changed:
        if key == 'jump_hosts':
            before, after = read_jump_hosts(current.get(key), quiet=True), read_jump_hosts(backup_values.get(key), quiet=True)
            print(f"  jump_hosts: {len(before)} JumpHost(s) -> {len(after)}, "
                  f"#{', #'.join(str(n) for n in sorted(set(before) | set(after)) if before.get(n) != after.get(n))} differ")
        elif key == 'allowed':
            def commands(entries):
                return [str(e.get('command') if isinstance(e, dict) else e) for e in entries or []]
            now, then = commands(current.get(key)), commands(backup_values.get(key))
            print(f"  allowed: {len(now)} command(s) -> {len(then)}"
                  + (f"; back: {', '.join(c for c in then if c not in now)}" if set(then) - set(now) else '')
                  + (f"; gone: {', '.join(c for c in now if c not in then)}" if set(now) - set(then) else ''))
        else:
            print(f"  {key}: [{config_text(current.get(key))}] -> [{config_text(backup_values.get(key))}]")
    if not confirm(f"Revert? The current {path.name} becomes {backup.name}, so this can be undone the same way"):
        print("Nothing changed.")
        return
    try:
        temp = path.with_name(path.name + '.tmp')
        temp_backup = backup.with_name(backup.name + '.tmp')
        temp.write_text(backup_text, encoding='utf-8', newline='')
        temp_backup.write_text(current_text, encoding='utf-8', newline='')
        os.replace(temp, path)
        os.replace(temp_backup, backup)
    except OSError as e:
        print(f"Couldn't revert: {e.strerror} - check {path.name} and {backup.name}.")
        return
    if path == ALLOWLIST_PATH:
        print("Reverted - the allow list above is used from the next macro run.")
        return
    reloaded = load_config() if app else load_health_checks()
    config.clear()
    config.update(reloaded)
    if not app:
        print("Reverted - the thresholds above apply from the next health check.")
        return
    if config['verify_ssl'] is False:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    print("Reverted - the settings above are in use now"
          + ('; log_folder and log_retention_days take effect the next time the tool starts.'
             if {'log_folder', 'log_retention_days'} & set(changed) else '.'))
