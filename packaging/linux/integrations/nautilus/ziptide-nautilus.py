"""Ziptide Nautilus (GNOME Files / Omarchy) context menu extension.

Install per-user:
  mkdir -p ~/.local/share/nautilus-python/extensions
  cp ziptide-nautilus.py ~/.local/share/nautilus-python/extensions/
  nautilus -q

System-wide:
  /usr/share/nautilus-python/extensions/ziptide-nautilus.py

Requires `python-nautilus` (Arch/Omarchy) or `python3-nautilus` (Debian/Ubuntu/Fedora)
and `ziptide-menu` + `ziptide` on PATH.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import List

import gi

try:
    gi.require_version("Nautilus", "4.0")
except ValueError:
    gi.require_version("Nautilus", "3.0")

from gi.repository import Gio, GObject, Nautilus  # type: ignore[import-untyped]

ARCHIVE_SUFFIXES = (
    ".tar.zst",
    ".tar.zstd",
    ".tar.gz",
    ".tar.xz",
    ".tar.bz2",
    ".tar.lz4",
    ".tar.lz",
    ".tar.lzma",
    ".tar.br",
    ".tzst",
    ".tgz",
    ".txz",
    ".tbz2",
    ".tbz",
    ".tlz",
    ".7z",
    ".zip",
    ".rar",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".zst",
    ".zstd",
    ".lz4",
    ".lz",
    ".lzma",
    ".br",
    ".iso",
    ".cab",
    ".wim",
    ".deb",
    ".rpm",
    ".cbz",
    ".cbr",
    ".cpio",
    ".squashfs",
    ".jar",
    ".arj",
    ".lha",
    ".lzh",
    ".xar",
)


def _is_archive(path: Path) -> bool:
    if not path.is_file():
        return False
    lower = path.name.lower()
    return any(lower.endswith(suffix) for suffix in ARCHIVE_SUFFIXES)


def _local_paths(files: List[Nautilus.FileInfo]) -> List[Path]:
    paths: List[Path] = []
    for item in files:
        if item.get_uri_scheme() != "file":
            continue
        raw = Gio.File.new_for_uri(item.get_uri()).get_path()
        if raw:
            paths.append(Path(raw))
    return paths


def _spawn_menu(args: List[str]) -> None:
    menu_bin = shutil.which("ziptide-menu")
    if not menu_bin:
        return
    subprocess.Popen(
        [menu_bin, *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


class ZiptideMenuProvider(GObject.GObject, Nautilus.MenuProvider):
    """Provides Ziptide archive extraction, browsing, compression, and checksum actions."""

    def get_file_items(self, *args: object) -> List[Nautilus.MenuItem]:
        # Nautilus 4.0 passes (files,); Nautilus 3.0 passes (window, files)
        files = args[-1] if args else []
        if not files or not shutil.which("ziptide-menu"):
            return []

        paths = _local_paths(files)  # type: ignore[arg-type]
        if not paths:
            return []

        top_item = Nautilus.MenuItem(
            name="ZiptideMenuProvider::ZiptideRoot",
            label="Ziptide",
            tip="Zero-telemetry archive actions via Ziptide",
            icon="ziptide",
        )
        submenu = Nautilus.Menu()
        top_item.set_submenu(submenu)

        str_paths = [str(p) for p in paths]
        all_archives = all(_is_archive(p) for p in paths)

        if len(paths) == 1 and all_archives:
            self._add_action(
                submenu,
                "BrowseTui",
                "Browse in Ziptide TUI",
                "Inspect archive safely in Ziptide terminal browser",
                ["--browse", str_paths[0]],
            )

        if all_archives:
            self._add_action(
                submenu,
                "ExtractSmart",
                "Extract Here (Smart)",
                "Auto-detect single root folder to keep directories tidy",
                ["--smart-extract", *str_paths],
            )
            self._add_action(
                submenu,
                "ExtractToFolder",
                "Extract to Folder",
                "Extract into a dedicated subfolder",
                ["--extract-to-folder", *str_paths],
            )
            self._add_action(
                submenu,
                "ExtractHere",
                "Extract Here",
                "Extract directly into the current folder",
                ["--extract-here", *str_paths],
            )
            self._add_action(
                submenu,
                "TestIntegrity",
                "Test Archive Integrity",
                "Verify archive contents without extracting",
                ["--test", *str_paths],
            )

        self._add_action(
            submenu,
            "CompressTarZst",
            "Compress to .tar.zst",
            "Create a fast Zstandard tar archive",
            ["--compress", "tar.zst", *str_paths],
        )
        self._add_action(
            submenu,
            "Compress7z",
            "Compress to .7z",
            "Create a high-ratio 7-Zip archive",
            ["--compress", "7z", *str_paths],
        )
        self._add_action(
            submenu,
            "CompressZip",
            "Compress to .zip",
            "Create a portable ZIP archive",
            ["--compress", "zip", *str_paths],
        )
        self._add_action(
            submenu,
            "ChecksumSha256",
            "Compute SHA-256 Checksum",
            "Compute SHA-256 via Ziptide and copy to clipboard",
            ["--checksum", *str_paths],
        )

        return [top_item]

    @staticmethod
    def _add_action(
        submenu: Nautilus.Menu,
        item_id: str,
        label: str,
        tip: str,
        menu_args: List[str],
    ) -> None:
        action = Nautilus.MenuItem(
            name=f"ZiptideMenuProvider::{item_id}",
            label=label,
            tip=tip,
        )
        action.connect("activate", lambda _menu, a=menu_args: _spawn_menu(a))
        submenu.append_item(action)
