"""Config file access tools (list, read, write, delete, backup, restore YAML files)."""

import logging
import os
import re
import shutil
import stat
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from homeassistant.core import HomeAssistant

from ..const import DOMAIN
from . import (
    ANNOTATION_DESTRUCTIVE,
    ANNOTATION_IDEMPOTENT,
    ANNOTATION_NON_IDEMPOTENT,
    ANNOTATION_READ_ONLY,
    dumps,
    error_result,
    register_tool,
)

_LOGGER = logging.getLogger(__name__)

_ALLOWED_SUFFIXES = {".yaml", ".yml"}

# Files blocked from direct read/write/delete via the config file tools.
# Each entry maps the lowercase filename to the reason the AI sees in the error,
# so when a write is rejected the AI can pick the right alternative tool instead
# of just seeing "blocked." The two block lists differ in scope because their
# reasons differ:
#   - _BLOCKED_ANYWHERE: sensitive data. Secrets must never be exposed to the AI
#     no matter where they live, so these match on basename at any depth —
#     `includes/secrets.yaml` is just as sensitive as `secrets.yaml`.
#   - _BLOCKED_AT_ROOT: a dedicated tool exists. Raw YAML edits would bypass HA's
#     storage layer and clobber UI-managed entries. HA only owns these at the
#     config root, so a split-config file that happens to be named
#     `packages/scripts.yaml` is the user's own and stays editable.
_BLOCKED_ANYWHERE = {
    "secrets.yaml": "contains sensitive credentials and must never be exposed",
    "secrets.yml": "contains sensitive credentials and must never be exposed",
}

_BLOCKED_AT_ROOT = {
    "automations.yaml": (
        "is owned by Home Assistant's UI and is rewritten on every change. "
        "Use create_automation / update_automation / delete_automation instead — "
        "they go through HA's storage layer and keep UI-managed automations consistent"
    ),
    "scenes.yaml": (
        "is owned by Home Assistant's UI and is rewritten on every change. "
        "Use create_scene / update_scene / delete_scene instead — "
        "they go through HA's storage layer and keep UI-managed scenes consistent"
    ),
    "scripts.yaml": (
        "is owned by Home Assistant's UI and is rewritten on every change. "
        "Use create_script / update_script / delete_script instead — "
        "they go through HA's storage layer and keep UI-managed scripts consistent"
    ),
}

_BACKUP_DIR_NAME = "mcp_backups"
_BACKUP_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}-\d+$")

_DISABLED_MESSAGE = (
    "Config file access is disabled. Enable it in the MCP Server integration "
    "settings: Settings → Devices & Services → MCP Server → Configure → "
    "Enable config file access."
)


class _Unreadable(Exception):
    """A config file the read cannot return, with the reason as its message."""


def _is_enabled(hass: HomeAssistant) -> bool:
    return hass.data.get(DOMAIN, {}).get("config_file_access", False)


def _config_dir(hass: HomeAssistant) -> Path:
    return Path(hass.config.config_dir)


def _resolve_safe(hass: HomeAssistant, filename: str) -> Path:
    """Return resolved Path inside config dir, or raise ValueError.

    `filename` may name a file in a subdirectory (e.g. 'includes/templates/x.yaml')
    so that split configurations — `!include_dir_merge_list`, `packages`, and
    friends — are reachable. Containment is enforced by resolving the joined path
    and requiring it to stay under the config directory; because `resolve()`
    follows symlinks, that single check covers '..' traversal, absolute paths, and
    symlinks pointing outside the config root. The explicit '..'/absolute rejections
    below are for a clearer error message, not for safety.
    """
    if not filename or not filename.strip():
        raise ValueError("Filename must not be empty")
    normalized = filename.replace(os.sep, "/")
    candidate = Path(filename)
    if candidate.is_absolute() or normalized.startswith("/"):
        raise ValueError(f"Absolute paths are not allowed, got '{filename}'")
    if ".." in normalized.split("/"):
        raise ValueError(f"Parent directory references ('..') are not allowed, got '{filename}'")

    basename = candidate.name.lower()
    blocked_reason = _BLOCKED_ANYWHERE.get(basename)
    if blocked_reason is None and candidate.parent == Path("."):
        blocked_reason = _BLOCKED_AT_ROOT.get(basename)
    if blocked_reason is not None:
        raise ValueError(f"Access to '{filename}' is blocked: {blocked_reason}")

    suffix = candidate.suffix.lower()
    if suffix not in _ALLOWED_SUFFIXES:
        raise ValueError(f"Only YAML files are supported (.yaml, .yml), got '{suffix or filename}'")

    config_dir = _config_dir(hass)
    path = config_dir / filename
    root = config_dir.resolve()
    resolved = path.resolve()
    # Paranoia check: resolved path must still be inside config_dir
    if not resolved.is_relative_to(root):
        raise ValueError("Path traversal detected")
    # Writes (temp file + rename) and deletes act on the entry at `path`, not on what
    # it resolves to. Through a symlinked parent ('out' -> '/outside') that entry is
    # outside config even when the file itself links back inside, so the directory
    # that holds the entry must be inside config as well.
    try:
        parent_resolved = path.parent.resolve(strict=True)
    except FileNotFoundError:
        parent_resolved = path.parent.resolve()
    if not parent_resolved.is_relative_to(root):
        raise ValueError("Path traversal detected: the parent directory is outside config")
    # Nor may the path pass through a linked folder that leaves config on the way,
    # even if a later link leads back inside ('a' -> '/outside', '/outside/b' -> 'sub').
    ancestor = config_dir
    for part in Path(filename).parts[:-1]:
        ancestor = ancestor / part
        if ancestor.is_symlink() and not ancestor.resolve().is_relative_to(root):
            raise ValueError(
                f"Path traversal detected: '{ancestor.relative_to(config_dir).as_posix()}' "
                "is a symlink to a folder outside config"
            )
    # A symlink inside the config dir can alias a blocked or non-YAML file under an
    # innocent name (e.g. 'notes.yaml' -> 'secrets.yaml' or '.storage/auth'), so the
    # name checks above are applied to the symlink's target as well.
    target_name = resolved.name.lower()
    target_reason = _BLOCKED_ANYWHERE.get(target_name)
    if target_reason is None and resolved.parent == root:
        target_reason = _BLOCKED_AT_ROOT.get(target_name)
    if target_reason is not None:
        raise ValueError(
            f"Access to '{filename}' is blocked: it resolves to "
            f"'{resolved.relative_to(root).as_posix()}', which {target_reason}"
        )
    if resolved.suffix.lower() not in _ALLOWED_SUFFIXES:
        raise ValueError(f"Access to '{filename}' is blocked: it resolves to a non-YAML file")
    # A hard link has no target to resolve, so only its inode shows it is secrets.
    if _is_hardlink_to_secrets(resolved, root):
        raise ValueError(f"Access to '{filename}' is blocked: it is a hard link to secrets.yaml")
    # The backup folder is managed by the backup/restore tools; editing snapshots
    # through the generic file tools would corrupt rollback state.
    if _BACKUP_DIR_NAME in path.resolve().relative_to(config_dir.resolve()).parts[:-1]:
        raise ValueError(
            f"Access to '{filename}' is blocked: it is inside the '{_BACKUP_DIR_NAME}' "
            "folder. Use list_config_backups / restore_config_backup instead"
        )
    return path


_SECRETS_FILES = {"secrets.yaml", "secrets.yml"}

# Directories skipped when listing recursively. These hold YAML that is not part of
# the user's own configuration (HA internals, vendored dependencies, our own backup
# snapshots), and walking them buries the real config in noise. Hidden directories
# (".storage", ".git", …) are skipped by the leading-dot rule instead of by name.
_SKIP_DIRS = {
    _BACKUP_DIR_NAME,
    "custom_components",
    "deps",
    "node_modules",
    "tts",
    "www",
}

# Guards against a pathological or symlink-looped tree turning a list call into an
# unbounded walk. Real split configs nest two or three levels.
_MAX_LIST_DEPTH = 6


def _is_hardlink_to_secrets(path: Path, root: Path) -> bool:
    """True if `path` is the same inode as a secrets file at the config root.

    Name checks cannot see a hard link: it resolves to itself. Only the root-level
    secrets files are compared; a hard link to some other sensitive file (such as
    `.storage/auth`) is not detected.
    """
    try:
        st = path.stat()
    except OSError:
        return False
    if st.st_nlink < 2:
        return False
    for name in _SECRETS_FILES:
        try:
            secret = (root / name).stat()
        except OSError:
            continue
        if (st.st_dev, st.st_ino) == (secret.st_dev, secret.st_ino):
            return True
    return False


def _backup_source_problem(entry: Path, root: Path) -> str | None:
    """Why `entry` must not be copied into a snapshot, or None if it may be.

    `shutil.copy2` follows symlinks, so the entry's name says nothing about what
    gets copied: 'notes.yaml' -> 'secrets.yaml' would put secrets in the snapshot.
    The checks therefore run on what the entry resolves to.
    """
    try:
        resolved = entry.resolve(strict=True)
    except (OSError, RuntimeError):
        return "it cannot be resolved"
    if not resolved.is_relative_to(root):
        return "it resolves outside the config directory"
    if resolved.name.lower() in _SECRETS_FILES:
        return "it resolves to a secrets file"
    if resolved.suffix.lower() not in _ALLOWED_SUFFIXES:
        return "it resolves to a non-YAML file"
    if _is_hardlink_to_secrets(resolved, root):
        return "it is a hard link to a secrets file"
    return None


def _yaml_files_in(directory: Path, skipped: list[str] | None = None) -> list[Path]:
    """Return sorted first-level YAML files for backups, excluding only secrets.

    Note: this is intentionally narrower than the block lists. Those lists
    keeps the AI from rewriting registry-owned files via the config tools, but
    those files MUST still be included in backups — otherwise a restore would
    silently drop the user's automations, scenes, or scripts. Only secrets are
    excluded so they never end up in `mcp_backups/`, and that includes anything
    aliasing them or pointing outside the config dir (see _backup_source_problem).
    Excluded aliases are appended to `skipped` as 'name (reason)'.
    """
    root = directory.resolve()
    files: list[Path] = []
    for entry in directory.iterdir():
        if not (
            entry.is_file()
            and entry.suffix.lower() in _ALLOWED_SUFFIXES
            and entry.name.lower() not in _SECRETS_FILES
        ):
            continue
        problem = _backup_source_problem(entry, root)
        if problem is not None:
            if skipped is not None:
                skipped.append(f"{entry.name} ({problem})")
            continue
        files.append(entry)
    return sorted(files)


def _backup_root(config_dir: Path) -> Path:
    """Return `<config>/mcp_backups`, refusing it if it is a symlink.

    Snapshot containment is checked against this folder, so a symlinked
    'mcp_backups' -> '/elsewhere' would move every backup, restore and cleanup there.
    A link to a folder inside config is refused too: the file tools block only paths
    that resolve under 'mcp_backups', so snapshots there would be editable by them.
    A real directory here always resolves inside config, so no other check is needed.
    """
    backup_root = config_dir / _BACKUP_DIR_NAME
    if backup_root.is_symlink():
        raise ValueError(
            f"'{_BACKUP_DIR_NAME}' is a symlink; refusing to use it as the backup folder"
        )
    return backup_root


def _copy_replace(src: Path, dest: Path) -> None:
    """Copy src over dest by writing a fresh temp file and renaming it into place.

    `shutil.copy2(src, dest)` opens dest for writing, which follows a symlink and
    writes into a hard link's shared inode. Renaming a new file over dest replaces
    the link itself instead. The temp name comes from mkstemp (O_EXCL), so a
    planted file or symlink cannot be written through either.
    """
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=f".{dest.name}.", suffix=".mcp_tmp")
    try:
        with os.fdopen(fd, "wb") as out, src.open("rb") as inp:
            shutil.copyfileobj(inp, out)
        shutil.copystat(src, tmp)
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


async def _run_config_check(hass: HomeAssistant) -> dict[str, Any]:
    """Run HA config validation and return a result dict."""
    from homeassistant.helpers.check_config import async_check_ha_config_file

    res = await async_check_ha_config_file(hass)
    errors = [str(err) for err in res.errors] if res.errors else []
    return {"valid": len(errors) == 0, "errors": errors}


def _create_backup_sync(config_dir: Path, skipped: list[str] | None = None) -> str | None:
    """Snapshot all first-level YAML files into mcp_backups/; return relative path or None.

    Aliases excluded from the snapshot are logged, and appended to `skipped` if given.
    """
    backup_root = _backup_root(config_dir)
    excluded: list[str] = []
    files = _yaml_files_in(config_dir, excluded)
    if excluded:
        _LOGGER.warning("Config backup skipped: %s", ", ".join(excluded))
        if skipped is not None:
            skipped.extend(excluded)
    if not files:
        return None
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S-%f")
    backup_dir = backup_root / timestamp
    backup_dir.mkdir(parents=True, exist_ok=True)
    for src in files:
        shutil.copy2(src, backup_dir / src.name)
    return f"{_BACKUP_DIR_NAME}/{timestamp}"


def _current_umask() -> int:
    """Return the process umask without changing it.

    `os.umask` can only be read by setting it, which races with other threads in
    Home Assistant. Linux reports it in /proc/self/status; elsewhere assume 022.
    """
    try:
        with open("/proc/self/status", encoding="ascii") as status:
            for line in status:
                if line.startswith("Umask:"):
                    return int(line.split()[1], 8)
    except (OSError, ValueError, IndexError):
        pass
    return 0o022


def _atomic_write(path: Path, content: str) -> None:
    """Write content to path atomically via temp file + os.replace.

    Avoids leaving the target half-written if the process dies mid-write.

    The temp file comes from mkstemp, the same pattern as `_copy_replace`: it is
    created with O_CREAT|O_EXCL under a random name, so a file, symlink or hard link
    planted at a temp name is never opened or written through (mkstemp moves on to
    another name). A fixed name such as '.<name>.mcp_tmp' would follow a planted link
    and let the caller's bytes land outside config or on secrets.yaml.

    mkstemp creates the file 0600. The mode is set through the descriptor instead:
    an existing regular file keeps its own mode, and a new file gets 0666 minus the
    umask, as a plain open would have given it.
    """
    if not path.parent.is_dir():
        raise ValueError(
            f"Target directory '{path.parent.name}/' does not exist. "
            "Create it in Home Assistant first, or save into an existing directory"
        )
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".mcp_tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            try:
                existing = os.stat(path, follow_symlinks=False)
            except FileNotFoundError:
                existing = None
            if existing is not None and stat.S_ISREG(existing.st_mode):
                mode = stat.S_IMODE(existing.st_mode)
            else:
                mode = 0o666 & ~_current_umask()
            os.fchmod(out.fileno(), mode)
            out.write(content)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


@register_tool(
    name="list_config_files",
    description=(
        "List YAML configuration files in the Home Assistant config directory "
        "(first level only by default; secrets.yaml is excluded). "
        "Pass recursive=true to also list files in subdirectories — use this for split "
        "configurations that use !include_dir_merge_list, !include_dir_named, or packages. "
        "Recursive results are paths relative to the config directory "
        "(e.g. 'includes/templates/dishwasher.yaml') and can be passed straight to "
        "get_config_file or save_config_file. "
        "Some listed files (automations.yaml, scenes.yaml, scripts.yaml) cannot be "
        "edited directly — use the dedicated CRUD tools for those instead"
    ),
    input_schema={
        "type": "object",
        "properties": {
            "recursive": {
                "type": "boolean",
                "description": (
                    "Include YAML files in subdirectories (default: false). "
                    "Skips hidden folders, custom_components, deps, www, and mcp_backups"
                ),
            }
        },
    },
    annotations=ANNOTATION_READ_ONLY,
)
async def list_config_files(hass: HomeAssistant, arguments: dict[str, Any]) -> dict[str, Any]:
    """List YAML files in the config directory, optionally recursing into subdirectories."""
    if not _is_enabled(hass):
        return error_result(_DISABLED_MESSAGE)
    config_dir = _config_dir(hass)
    recursive = bool(arguments.get("recursive", False))
    try:
        files = await hass.async_add_executor_job(_list_yaml_filenames_sync, config_dir, recursive)
        return {"content": [{"type": "text", "text": dumps(files)}]}
    except Exception as e:
        return error_result(f"Error listing config files: {e}")


def _list_yaml_filenames_sync(config_dir: Path, recursive: bool = False) -> list[str]:
    """Return YAML filenames in config_dir, sorted.

    When `recursive`, walks subdirectories and returns paths relative to the config
    directory (e.g. 'includes/templates/dishwasher.yaml') — the same form the other
    config file tools accept as `filename`. Secrets are excluded at every depth.
    """
    if not recursive:
        return [f.name for f in _yaml_files_in(config_dir)]

    root = config_dir.resolve()
    found: list[str] = []

    def _walk(directory: Path, depth: int) -> None:
        if depth > _MAX_LIST_DEPTH:
            return
        try:
            entries = sorted(directory.iterdir())
        except OSError:
            return
        for entry in entries:
            if entry.is_dir():
                if entry.name.startswith(".") or entry.name.lower() in _SKIP_DIRS:
                    continue
                # Never follow a symlink out of the config directory.
                try:
                    if not entry.resolve().is_relative_to(root):
                        continue
                except OSError:
                    continue
                _walk(entry, depth + 1)
            elif (
                entry.is_file()
                and entry.suffix.lower() in _ALLOWED_SUFFIXES
                and entry.name.lower() not in _SECRETS_FILES
            ):
                # A file symlink pointing outside is rejected on read, so listing it
                # would only offer a path that always errors.
                try:
                    if not entry.resolve().is_relative_to(root):
                        continue
                except OSError:
                    continue
                found.append(entry.relative_to(config_dir).as_posix())

    _walk(config_dir, 0)
    return sorted(found)


@register_tool(
    name="get_config_file",
    description=(
        "Read the contents of a YAML configuration file from the Home Assistant config directory. "
        "Accepts subdirectory paths (e.g. 'includes/templates/dishwasher.yaml') so split "
        "configurations are readable; use list_config_files with recursive=true to discover them. "
        "secrets.yaml is blocked at any depth, and top-level "
        "automations.yaml / scenes.yaml / scripts.yaml are blocked from direct access — "
        "use list_automations / list_scenes / list_scripts (and their get_*_config variants) "
        "for those"
    ),
    input_schema={
        "type": "object",
        "properties": {
            "filename": {
                "type": "string",
                "description": (
                    "File path relative to the config directory, e.g. 'configuration.yaml' "
                    "or 'includes/templates/dishwasher.yaml'"
                ),
            }
        },
        "required": ["filename"],
    },
    annotations=ANNOTATION_READ_ONLY,
)
async def get_config_file(hass: HomeAssistant, arguments: dict[str, Any]) -> dict[str, Any]:
    """Read a YAML config file."""
    if not _is_enabled(hass):
        return error_result(_DISABLED_MESSAGE)
    try:
        path = _resolve_safe(hass, arguments["filename"])
        result = await hass.async_add_executor_job(
            _read_config_file_sync, path, arguments["filename"]
        )
        return {"content": [{"type": "text", "text": result}]}
    except _Unreadable as e:
        return error_result(str(e))
    except Exception as e:
        return error_result(f"Error reading config file: {e}")


def _read_config_file_sync(path: Path, filename: str) -> str:
    """Return file contents, raising _Unreadable for a missing or oversized file."""
    if not path.exists():
        raise _Unreadable(f"File '{filename}' does not exist")
    size = path.stat().st_size
    if size > 1_048_576:
        raise _Unreadable(
            f"File '{filename}' is too large ({size} bytes). Maximum allowed size is 1 MB"
        )
    return path.read_text(encoding="utf-8")


@register_tool(
    name="save_config_file",
    description=(
        "Write or replace a YAML configuration file in the Home Assistant config directory. "
        "Accepts subdirectory paths (e.g. 'includes/templates/dishwasher.yaml') for split "
        "configurations; the target directory must already exist. "
        "secrets.yaml is blocked at any depth, and top-level "
        "automations.yaml / scenes.yaml / scripts.yaml are blocked from direct edits — "
        "use create_automation/update_automation, create_scene/update_scene, or "
        "create_script/update_script for those. "
        "Creates the file if it does not exist. "
        "Automatically backs up all first-level YAML files before writing and runs a config "
        "check after. Note the automatic backup does NOT cover files in subdirectories. "
        "When editing multiple files prefer batch_edit_config_files to avoid redundant backups"
    ),
    input_schema={
        "type": "object",
        "properties": {
            "filename": {
                "type": "string",
                "description": (
                    "File path relative to the config directory, e.g. 'configuration.yaml' "
                    "or 'includes/templates/dishwasher.yaml'"
                ),
            },
            "content": {
                "type": "string",
                "description": "Full YAML content to write",
            },
            "run_check": {
                "type": "boolean",
                "description": (
                    "Run Home Assistant config validation after saving (default: true). "
                    "Reports errors without undoing the save"
                ),
            },
        },
        "required": ["filename", "content"],
    },
    annotations=ANNOTATION_IDEMPOTENT,
)
async def save_config_file(hass: HomeAssistant, arguments: dict[str, Any]) -> dict[str, Any]:
    """Back up all YAML files, write the new content, then optionally validate."""
    if not _is_enabled(hass):
        return error_result(_DISABLED_MESSAGE)
    try:
        path = _resolve_safe(hass, arguments["filename"])
        backup_path = await hass.async_add_executor_job(
            _backup_and_write_sync, _config_dir(hass), path, arguments["content"]
        )
        lines = [f"Successfully saved '{arguments['filename']}'"]
        if backup_path:
            lines.append(f"Backup: {backup_path}")

        if arguments.get("run_check", True):
            try:
                check = await _run_config_check(hass)
                if check["valid"]:
                    lines.append("Config check: OK")
                else:
                    lines.append("Config check: ERRORS FOUND")
                    for err in check["errors"]:
                        lines.append(f"  - {err}")
            except Exception as check_err:
                lines.append(f"Config check failed to run: {check_err}")

        return {"content": [{"type": "text", "text": "\n".join(lines)}]}
    except Exception as e:
        return error_result(f"Error saving config file: {e}")


@register_tool(
    name="delete_config_file",
    description=(
        "Delete a YAML configuration file from the Home Assistant config directory. "
        "Accepts subdirectory paths (e.g. 'includes/templates/dishwasher.yaml'). "
        "secrets.yaml is blocked at any depth, and top-level "
        "automations.yaml / scenes.yaml / scripts.yaml are blocked — "
        "use delete_automation, delete_scene, or delete_script for those. "
        "Automatically backs up all first-level YAML files before deleting. "
        "Note the automatic backup does NOT cover files in subdirectories. "
        "When deleting multiple files prefer batch_edit_config_files to avoid redundant backups"
    ),
    input_schema={
        "type": "object",
        "properties": {
            "filename": {
                "type": "string",
                "description": (
                    "File path to delete relative to the config directory, "
                    "e.g. 'my_custom.yaml' or 'includes/templates/old.yaml'"
                ),
            }
        },
        "required": ["filename"],
    },
    annotations=ANNOTATION_DESTRUCTIVE,
)
async def delete_config_file(hass: HomeAssistant, arguments: dict[str, Any]) -> dict[str, Any]:
    """Back up all YAML files, then delete the target file."""
    if not _is_enabled(hass):
        return error_result(_DISABLED_MESSAGE)
    try:
        path = _resolve_safe(hass, arguments["filename"])
        result = await hass.async_add_executor_job(_backup_and_delete_sync, _config_dir(hass), path)
        if not result["existed"]:
            return error_result(f"File '{arguments['filename']}' does not exist")
        lines = [f"Successfully deleted '{arguments['filename']}'"]
        if result["backup"]:
            lines.append(f"Backup: {result['backup']}")
        return {"content": [{"type": "text", "text": "\n".join(lines)}]}
    except Exception as e:
        return error_result(f"Error deleting config file: {e}")


def _backup_and_write_sync(config_dir: Path, path: Path, content: str) -> str | None:
    """Snapshot YAML files then atomically write content to path. Returns backup path."""
    backup_path = _create_backup_sync(config_dir)
    _atomic_write(path, content)
    return backup_path


def _backup_and_delete_sync(config_dir: Path, path: Path) -> dict[str, Any]:
    """Snapshot YAML files then delete path. Returns {existed, backup}."""
    if not path.exists():
        return {"existed": False, "backup": None}
    backup_path = _create_backup_sync(config_dir)
    path.unlink()
    return {"existed": True, "backup": backup_path}


def _apply_batch_edit_sync(
    config_dir: Path,
    save_paths: list[tuple[str, Path, str]],
    delete_paths: list[tuple[str, Path]],
) -> dict[str, Any]:
    """Run batch_edit_config_files's FS work: missing-check, backup, writes, deletes."""
    missing = [fn for fn, path in delete_paths if not path.exists()]
    if missing:
        return {"missing": missing}

    backup_path = _create_backup_sync(config_dir)

    saved: list[str] = []
    errors: list[str] = []
    for filename, path, content in save_paths:
        try:
            _atomic_write(path, content)
            saved.append(filename)
        except Exception as e:
            errors.append(f"save '{filename}': {e}")

    deleted: list[str] = []
    for filename, path in delete_paths:
        try:
            path.unlink()
            deleted.append(filename)
        except Exception as e:
            errors.append(f"delete '{filename}': {e}")

    return {
        "missing": None,
        "backup": backup_path,
        "saved": saved,
        "deleted": deleted,
        "errors": errors,
    }


@register_tool(
    name="batch_edit_config_files",
    description=(
        "Write and/or delete multiple YAML config files in one operation. "
        "Filenames may include subdirectories (e.g. 'includes/templates/dishwasher.yaml'). "
        "Creates one backup of all first-level YAML files before any changes (subdirectory "
        "files are not covered by it) and runs one config check after all changes. "
        "Prefer this over repeated save_config_file or delete_config_file calls "
        "when touching more than one file — avoids redundant backups"
    ),
    input_schema={
        "type": "object",
        "properties": {
            "saves": {
                "type": "array",
                "description": "Files to write or create. Each needs 'filename' and 'content'.",
                "items": {
                    "type": "object",
                    "properties": {
                        "filename": {
                            "type": "string",
                            "description": (
                                "e.g. 'templates.yaml' or 'includes/templates/dishwasher.yaml'"
                            ),
                        },
                        "content": {"type": "string", "description": "Full YAML content to write"},
                    },
                    "required": ["filename", "content"],
                },
            },
            "deletes": {
                "type": "array",
                "description": "File paths to delete, relative to the config directory.",
                "items": {"type": "string"},
            },
            "run_check": {
                "type": "boolean",
                "description": "Run HA config validation after all changes (default: true)",
            },
        },
    },
    annotations=ANNOTATION_DESTRUCTIVE,
)
async def batch_edit_config_files(hass: HomeAssistant, arguments: dict[str, Any]) -> dict[str, Any]:
    """One backup → apply all saves → apply all deletes → one config check."""
    if not _is_enabled(hass):
        return error_result(_DISABLED_MESSAGE)

    saves: list[dict] = arguments.get("saves") or []
    deletes: list[str] = arguments.get("deletes") or []

    if not saves and not deletes:
        return error_result("Error: provide at least one entry in 'saves' or 'deletes'")

    # Phase 1: validate all filenames before touching anything
    try:
        save_paths = [
            (entry["filename"], _resolve_safe(hass, entry["filename"]), entry["content"])
            for entry in saves
        ]
    except (ValueError, KeyError) as e:
        return error_result(f"Error in saves: {e}")

    try:
        delete_paths = [(fn, _resolve_safe(hass, fn)) for fn in deletes]
    except ValueError as e:
        return error_result(f"Error in deletes: {e}")

    # Phases 2-4 (check missing-deletes → backup → write → delete) all touch the
    # filesystem and must run off the event loop in one executor hop.
    batch_result = await hass.async_add_executor_job(
        _apply_batch_edit_sync, _config_dir(hass), save_paths, delete_paths
    )

    if batch_result.get("missing"):
        return error_result(
            "Error: file(s) to delete do not exist: " + ", ".join(batch_result["missing"])
        )

    backup_path = batch_result["backup"]
    saved: list[str] = batch_result["saved"]
    deleted: list[str] = batch_result["deleted"]
    errors: list[str] = batch_result["errors"]

    # Phase 5: build response
    lines: list[str] = []
    if saved:
        lines.append(f"Saved ({len(saved)}): " + ", ".join(saved))
    if deleted:
        lines.append(f"Deleted ({len(deleted)}): " + ", ".join(deleted))
    if backup_path:
        lines.append(f"Backup: {backup_path}")
    if errors:
        lines.append("Errors:")
        lines.extend(f"  - {e}" for e in errors)

    if arguments.get("run_check", True):
        try:
            check = await _run_config_check(hass)
            if check["valid"]:
                lines.append("Config check: OK")
            else:
                lines.append("Config check: ERRORS FOUND")
                for err in check["errors"]:
                    lines.append(f"  - {err}")
        except Exception as check_err:
            lines.append(f"Config check failed to run: {check_err}")

    # A file that could not be written or deleted is a failed call, even when the
    # rest of the batch went through.
    if errors:
        return error_result("\n".join(lines))
    return {"content": [{"type": "text", "text": "\n".join(lines)}]}


@register_tool(
    name="backup_config_files",
    description=(
        "Create a timestamped backup of all first-level YAML configuration files "
        "into a 'mcp_backups/<timestamp>' subfolder inside the config directory. "
        "secrets.yaml is never included. "
        "Call this before bulk edits to preserve a rollback snapshot"
    ),
    input_schema={"type": "object", "properties": {}},
    annotations=ANNOTATION_NON_IDEMPOTENT,
)
async def backup_config_files(hass: HomeAssistant, arguments: dict[str, Any]) -> dict[str, Any]:
    """Copy all first-level YAML files (except secrets) into a timestamped backup folder."""
    if not _is_enabled(hass):
        return error_result(_DISABLED_MESSAGE)
    try:
        result = await hass.async_add_executor_job(_backup_and_list_sync, _config_dir(hass))
        skipped_lines = []
        if result["skipped"]:
            skipped_lines = ["Skipped (not backed up):"] + [f"  - {s}" for s in result["skipped"]]
        if result["backup"] is None:
            text = "\n".join(["No YAML files found to back up", *skipped_lines])
            return {"content": [{"type": "text", "text": text}]}
        files = result["files"]
        text = "\n".join(
            [
                f"Backup created at '{result['backup']}' ({len(files)} files):",
                *[f"  - {f}" for f in files],
                *skipped_lines,
            ]
        )
        return {"content": [{"type": "text", "text": text}]}
    except Exception as e:
        return error_result(f"Error creating backup: {e}")


def _backup_and_list_sync(config_dir: Path) -> dict[str, Any]:
    """Snapshot and list the files placed into the new backup directory."""
    skipped: list[str] = []
    backup_path = _create_backup_sync(config_dir, skipped)
    if backup_path is None:
        return {"backup": None, "files": [], "skipped": skipped}
    backup_dir = config_dir / backup_path
    files = sorted(f.name for f in backup_dir.iterdir() if f.is_file())
    return {"backup": backup_path, "files": files, "skipped": skipped}


@register_tool(
    name="list_config_backups",
    description=(
        "List all available config file backups created by backup_config_files, "
        "newest first. Shows the timestamp and number of files in each backup"
    ),
    input_schema={"type": "object", "properties": {}},
    annotations=ANNOTATION_READ_ONLY,
)
async def list_config_backups(hass: HomeAssistant, arguments: dict[str, Any]) -> dict[str, Any]:
    """List available backup snapshots, newest first."""
    if not _is_enabled(hass):
        return error_result(_DISABLED_MESSAGE)
    try:
        result = await hass.async_add_executor_job(_list_backups_sync, _config_dir(hass))
        if not result:
            return {"content": [{"type": "text", "text": "No backups found"}]}
        return {"content": [{"type": "text", "text": dumps(result)}]}
    except Exception as e:
        return error_result(f"Error listing backups: {e}")


def _list_backups_sync(config_dir: Path) -> list[dict[str, Any]]:
    """List backup snapshots and their contents, newest first. Empty list if no backups."""
    backup_root = _backup_root(config_dir)
    if not backup_root.exists():
        return []
    # Snapshots are real directories made by this module; a symlinked one would list
    # whatever folder it points at.
    backups = sorted(
        (
            d
            for d in backup_root.iterdir()
            if not d.is_symlink() and d.is_dir() and _BACKUP_TS_RE.match(d.name)
        ),
        key=lambda d: d.name,
        reverse=True,
    )
    result: list[dict[str, Any]] = []
    for backup_dir in backups:
        files = [f.name for f in backup_dir.iterdir() if f.is_file()]
        result.append({"timestamp": backup_dir.name, "files": sorted(files)})
    return result


@register_tool(
    name="cleanup_config_backups",
    description=(
        "Delete backup snapshots older than a given number of days. "
        "Defaults to 30 days. Use this to keep the mcp_backups folder from growing indefinitely. "
        "Returns the number of snapshots deleted and how many remain"
    ),
    input_schema={
        "type": "object",
        "properties": {
            "older_than_days": {
                "type": "integer",
                "description": "Delete backups older than this many days (default: 30, minimum: 1)",
            }
        },
    },
    annotations=ANNOTATION_DESTRUCTIVE,
)
async def cleanup_config_backups(hass: HomeAssistant, arguments: dict[str, Any]) -> dict[str, Any]:
    """Delete backup snapshots older than older_than_days days."""
    if not _is_enabled(hass):
        return error_result(_DISABLED_MESSAGE)

    older_than_days = arguments.get("older_than_days", 30)
    if not isinstance(older_than_days, int) or older_than_days < 1:
        return error_result("Error: older_than_days must be an integer >= 1")

    try:
        result = await hass.async_add_executor_job(
            _cleanup_backups_sync, _config_dir(hass), older_than_days
        )
        if result is None:
            return {"content": [{"type": "text", "text": "No backups found"}]}
        deleted: list[str] = result["deleted"]
        kept: list[str] = result["kept"]
        lines = [f"Deleted {len(deleted)} backup(s) older than {older_than_days} day(s)."]
        if deleted:
            lines.extend(f"  - {name}" for name in sorted(deleted))
        lines.append(f"{len(kept)} backup(s) remaining.")
        return {"content": [{"type": "text", "text": "\n".join(lines)}]}
    except Exception as e:
        return error_result(f"Error cleaning up backups: {e}")


def _cleanup_backups_sync(config_dir: Path, older_than_days: int) -> dict[str, list[str]] | None:
    """Remove backup snapshots older than older_than_days. Returns None if no backups exist."""
    backup_root = _backup_root(config_dir)
    if not backup_root.exists():
        return None
    cutoff = datetime.now() - timedelta(days=older_than_days)
    deleted: list[str] = []
    kept: list[str] = []
    for d in backup_root.iterdir():
        # rmtree refuses a symlink, which would abort the whole cleanup; a link is not
        # a snapshot this module made, so leave it alone.
        if d.is_symlink():
            continue
        if not d.is_dir() or not _BACKUP_TS_RE.match(d.name):
            continue
        try:
            ts = datetime.strptime(d.name, "%Y-%m-%d_%H-%M-%S-%f")
        except ValueError:
            continue
        if ts < cutoff:
            shutil.rmtree(d)
            deleted.append(d.name)
        else:
            kept.append(d.name)
    if not deleted and not kept:
        return None
    return {"deleted": deleted, "kept": kept}


@register_tool(
    name="restore_config_backup",
    description=(
        "Restore YAML config files from a backup snapshot. "
        "Restores the latest backup by default, or a specific one by timestamp. "
        "Only files present in the backup are overwritten; "
        "files added after the backup are left untouched. "
        "Automatically creates a pre-restore snapshot of the current state "
        "and runs a config check after restoring"
    ),
    input_schema={
        "type": "object",
        "properties": {
            "timestamp": {
                "type": "string",
                "description": (
                    "Backup timestamp to restore (as shown by list_config_backups). "
                    "Omit to restore the latest backup"
                ),
            }
        },
    },
    annotations=ANNOTATION_DESTRUCTIVE,
)
async def restore_config_backup(hass: HomeAssistant, arguments: dict[str, Any]) -> dict[str, Any]:
    """Restore files from a backup snapshot into the config directory."""
    if not _is_enabled(hass):
        return error_result(_DISABLED_MESSAGE)
    try:
        result = await hass.async_add_executor_job(
            _restore_backup_sync, _config_dir(hass), arguments.get("timestamp")
        )
        if "error" in result:
            return error_result(result["error"])

        lines = [
            f"Restored {len(result['restored'])} files from backup '{result['backup_name']}':",
            *[f"  - {f}" for f in result["restored"]],
        ]
        if result.get("skipped"):
            lines.append("Skipped (not restored):")
            lines.extend(f"  - {s}" for s in result.get("skipped"))
        if result["pre_restore"]:
            lines.append(f"Pre-restore snapshot: {result['pre_restore']}")

        try:
            check = await _run_config_check(hass)
            if check["valid"]:
                lines.append("Config check: OK")
            else:
                lines.append("Config check: ERRORS FOUND")
                for err in check["errors"]:
                    lines.append(f"  - {err}")
        except Exception as check_err:
            lines.append(f"Config check failed to run: {check_err}")

        return {"content": [{"type": "text", "text": "\n".join(lines)}]}
    except Exception as e:
        return error_result(f"Error restoring backup: {e}")


def _restore_backup_sync(config_dir: Path, timestamp: str | None) -> dict[str, Any]:
    """Pick a backup, snapshot the current state, copy backup files back. Returns a result dict."""
    try:
        backup_root = _backup_root(config_dir)
    except ValueError as e:
        return {"error": str(e)}
    if not backup_root.exists():
        return {"error": "No backups found"}

    if timestamp is not None:
        # The timestamp is joined onto a path, so anything but a snapshot name
        # ('../includes', '/share/x') would restore from an arbitrary directory.
        if not isinstance(timestamp, str) or not _BACKUP_TS_RE.fullmatch(timestamp):
            return {
                "error": (
                    f"Invalid backup timestamp '{timestamp}'. "
                    "Use a timestamp listed by list_config_backups"
                )
            }
        backup_dir = backup_root / timestamp
        if not backup_dir.is_dir():
            return {"error": f"Backup '{timestamp}' not found"}
    else:
        # The latest snapshot as list_config_backups shows it: symlinks are skipped.
        candidates = sorted(
            (
                d
                for d in backup_root.iterdir()
                if not d.is_symlink() and d.is_dir() and _BACKUP_TS_RE.match(d.name)
            ),
            key=lambda d: d.name,
        )
        if not candidates:
            return {"error": "No backups found"}
        backup_dir = candidates[-1]

    # A snapshot directory that is a symlink out of the backup folder is not a
    # snapshot this module made.
    if not backup_dir.resolve().is_relative_to(backup_root.resolve()):
        return {"error": f"Backup '{backup_dir.name}' is outside the backup folder"}
    # Nor is one that links to another folder inside it.
    if backup_dir.is_symlink():
        return {"error": f"Backup '{backup_dir.name}' is a symlink, not a snapshot"}

    pre_restore = _create_backup_sync(config_dir)

    restored: list[str] = []
    skipped: list[str] = []
    for src in sorted(backup_dir.iterdir()):
        # Snapshots hold copies (copy2 follows links), never symlinks, and never
        # secrets; anything else in a snapshot folder was not put there by us.
        if src.is_symlink():
            continue
        if src.name.lower() in _SECRETS_FILES:
            continue
        if src.is_file() and src.suffix.lower() in _ALLOWED_SUFFIXES:
            # copy2 always writes a new file, so a snapshot file has one link. One with
            # more may be a hard link to secrets.yaml, and restoring it would turn it
            # into an ordinary copy the read tools no longer recognise as secrets.
            if src.lstat().st_nlink > 1:
                skipped.append(f"{src.name} (hard link in the snapshot)")
                continue
            dest = config_dir / src.name
            # Writing through a destination symlink would land wherever it points,
            # possibly outside config or onto secrets.yaml. Leave the link alone.
            if dest.is_symlink():
                skipped.append(f"{src.name} (destination is a symlink)")
                continue
            _copy_replace(src, dest)
            restored.append(src.name)

    if not restored:
        error = f"Backup '{backup_dir.name}' contained no YAML files"
        if skipped:
            error = f"Backup '{backup_dir.name}': nothing restored. Skipped: " + ", ".join(skipped)
        return {"error": error}

    return {
        "backup_name": backup_dir.name,
        "pre_restore": pre_restore,
        "restored": restored,
        "skipped": skipped,
    }
