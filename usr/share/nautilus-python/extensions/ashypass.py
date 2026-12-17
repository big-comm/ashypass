"""Ashy Pass protected folders in the Files context menu: protect a folder,
or open and lock one that Ashy Pass protects."""

import gettext
import os
import re
import shutil

import gi

gi.require_version("Gtk", "4.0")
try:
    gi.require_version("Nautilus", "4.1")
except ValueError:
    gi.require_version("Nautilus", "4.0")

from gi.repository import Gio, GObject, Nautilus  # noqa: E402 (after gi.require_version)

DOMAIN = "ashypass"
gettext.bindtextdomain(DOMAIN, "/usr/share/locale")

# Same suffix as `ashypass_core::protected_folder::CIPHER_SUFFIX`: the
# encrypted files of FOLDER sit in the hidden sibling `.FOLDER.ashypass`.
CIPHER_SUFFIX = ".ashypass"
EXECUTABLE = shutil.which("ashypass")
_OCTAL_ESCAPE = re.compile(r"\\([0-7]{3})")


def _(message):
    return gettext.dgettext(DOMAIN, message)


def _open_folders():
    """Mount points of gocryptfs folders, from the kernel's mount table."""
    points = set()
    with open(
        "/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape"
    ) as table:
        for line in table:
            fields, _sep, source = line.partition(" - ")
            if source.split(" ", 1)[0] == "fuse.gocryptfs":
                point = fields.split(" ")[4]
                points.add(_OCTAL_ESCAPE.sub(lambda m: chr(int(m.group(1), 8)), point))
    return points


def _run(_item, option, path):
    # Gio reaps the child when it exits; the running Ashy Pass, if any, does
    # the work and this one quits at once.
    process = Gio.Subprocess.new([EXECUTABLE, option, path], Gio.SubprocessFlags.NONE)
    process.wait_async(None, None)


def _item(name, label, option, path):
    item = Nautilus.MenuItem(name=f"AshyPass::{name}", label=label)
    item.connect("activate", _run, option, path)
    return item


class AshyPassExtension(GObject.GObject, Nautilus.MenuProvider):
    def get_file_items(self, files):
        if not EXECUTABLE or len(files) != 1 or not files[0].is_directory():
            return []
        path = Gio.File.new_for_uri(files[0].get_uri()).get_path()
        if not path:
            return []
        # The mount table names the real path, not one through a symlink.
        path = os.path.realpath(path)
        parent, name = os.path.split(path)
        if name.startswith(".") and name.endswith(CIPHER_SUFFIX):
            return []
        if not os.path.isdir(os.path.join(parent, f".{name}{CIPHER_SUFFIX}")):
            return [
                _item("Protect", _("Protect with Ashy Pass"), "--protect-folder", path)
            ]
        try:
            is_open = path in _open_folders()
        except OSError:
            return []
        if is_open:
            return [_item("Lock", _("Lock with Ashy Pass"), "--lock-folder", path)]
        return [_item("Open", _("Open with Ashy Pass"), "--open-folder", path)]
