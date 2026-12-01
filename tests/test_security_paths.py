"""Path-validation tests for the file tools, written against real tmp directories.

Each test builds the layout an attacker would need (traversal strings, symlinks,
sibling directories) and checks the tool refuses it, rather than asserting on the
validation code's shape.
"""

import os
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import pytest

from custom_components.mcp_server_http_transport.const import DOMAIN
from custom_components.mcp_server_http_transport.tools.config_files import (
    _resolve_safe,
    backup_config_files,
    batch_edit_config_files,
    cleanup_config_backups,
    delete_config_file,
    get_config_file,
    list_config_backups,
    restore_config_backup,
    save_config_file,
)
from custom_components.mcp_server_http_transport.tools.images import get_image_file

_TS = "2026-01-01_10-00-00-000000"


def _hass(config_dir: Path) -> Mock:
    hass = Mock()
    hass.config.config_dir = str(config_dir)
    hass.data = {DOMAIN: {"config_file_access": True, "image_file_access": True}}

    # Mirrors HA's Config.is_allowed_path: resolve, then require containment.
    def _is_allowed(path: str) -> bool:
        return Path(path).resolve().is_relative_to(config_dir.resolve())

    hass.config.is_allowed_path = Mock(side_effect=_is_allowed)

    async def _run(fn, *args):
        return fn(*args)

    hass.async_add_executor_job = AsyncMock(side_effect=_run)
    return hass


@pytest.fixture
def layout(tmp_path):
    """tmp/config (the HA config dir), tmp/config2 (a sibling), tmp/outside."""
    config = tmp_path / "config"
    sibling = tmp_path / "config2"
    outside = tmp_path / "outside"
    for d in (config, sibling, outside):
        d.mkdir()
    (sibling / "x.yaml").write_text("sibling: true\n")
    (outside / "x.yaml").write_text("outside: true\n")
    (config / "configuration.yaml").write_text("homeassistant:\n")
    (config / "secrets.yaml").write_text("api_key: SECRET\n")
    (config / "automations.yaml").write_text("[]\n")
    return config, sibling, outside


def _inside(path: Path, config: Path) -> bool:
    return path.resolve().is_relative_to(config.resolve())


class TestResolveSafeTraversal:
    @pytest.mark.parametrize(
        "name",
        ["../outside/x.yaml", "sub/../../outside/x.yaml", "../config2/x.yaml"],
    )
    def test_dotdot_rejected(self, layout, name):
        config, _, _ = layout
        with pytest.raises(ValueError):
            _resolve_safe(_hass(config), name)

    def test_absolute_rejected(self, layout):
        config, _, outside = layout
        with pytest.raises(ValueError):
            _resolve_safe(_hass(config), str(outside / "x.yaml"))

    def test_symlinked_file_escape_rejected(self, layout):
        config, _, outside = layout
        (config / "link.yaml").symlink_to(outside / "x.yaml")
        with pytest.raises(ValueError, match="traversal"):
            _resolve_safe(_hass(config), "link.yaml")

    def test_symlinked_dir_escape_rejected(self, layout):
        config, _, outside = layout
        (config / "inc").symlink_to(outside, target_is_directory=True)
        with pytest.raises(ValueError, match="traversal"):
            _resolve_safe(_hass(config), "inc/x.yaml")

    def test_sibling_prefix_dir_rejected(self, layout):
        """'/x/config2' starts with the string '/x/config'; containment must be by part."""
        config, sibling, _ = layout
        assert str(sibling.resolve()).startswith(str(config.resolve()))
        (config / "c2").symlink_to(sibling, target_is_directory=True)
        with pytest.raises(ValueError, match="traversal"):
            _resolve_safe(_hass(config), "c2/x.yaml")

    @pytest.mark.parametrize("name", ["..\\outside\\x.yaml", "%2e%2e/outside/x.yaml"])
    def test_backslash_and_urlencoding_stay_literal(self, layout, name):
        """Not separators or escapes on Linux: the result is a literal name inside config."""
        config, _, _ = layout
        try:
            path = _resolve_safe(_hass(config), name)
        except ValueError:
            return  # refusing is also safe
        assert _inside(path, config)

    async def test_null_byte_rejected(self, layout):
        config, _, _ = layout
        result = await get_config_file(_hass(config), {"filename": "configuration\x00.yaml"})
        assert result["content"][0]["text"].startswith("Error")


class TestResolveSafeSymlinkAlias:
    def test_alias_to_secrets_rejected(self, layout):
        config, _, _ = layout
        (config / "notes.yaml").symlink_to(config / "secrets.yaml")
        with pytest.raises(ValueError, match="secrets.yaml"):
            _resolve_safe(_hass(config), "notes.yaml")

    async def test_alias_to_secrets_not_readable(self, layout):
        config, _, _ = layout
        (config / "notes.yaml").symlink_to(config / "secrets.yaml")
        result = await get_config_file(_hass(config), {"filename": "notes.yaml"})
        assert "SECRET" not in result["content"][0]["text"]

    def test_alias_to_root_automations_rejected(self, layout):
        config, _, _ = layout
        (config / "pkg").mkdir()
        (config / "pkg" / "a.yaml").symlink_to(config / "automations.yaml")
        with pytest.raises(ValueError, match="automations.yaml"):
            _resolve_safe(_hass(config), "pkg/a.yaml")

    def test_alias_to_non_yaml_rejected(self, layout):
        config, _, _ = layout
        (config / ".storage").mkdir()
        (config / ".storage" / "auth").write_text('{"refresh_tokens": []}')
        (config / "auth.yaml").symlink_to(config / ".storage" / "auth")
        with pytest.raises(ValueError, match="non-YAML"):
            _resolve_safe(_hass(config), "auth.yaml")

    def test_plain_subdir_file_still_allowed(self, layout):
        config, _, _ = layout
        (config / "packages").mkdir()
        (config / "packages" / "scripts.yaml").write_text("x: 1\n")
        assert _resolve_safe(_hass(config), "packages/scripts.yaml") == (
            config / "packages" / "scripts.yaml"
        )


@patch(
    "custom_components.mcp_server_http_transport.tools.config_files._run_config_check",
    new=AsyncMock(return_value={"valid": True, "errors": []}),
)
class TestRestoreTimestamp:
    async def test_dotdot_timestamp_inside_config_rejected(self, layout):
        """'../includes' stays inside config, so only the timestamp check stops it."""
        config, _, _ = layout
        (config / "mcp_backups" / _TS).mkdir(parents=True)
        (config / "includes").mkdir()
        (config / "includes" / "configuration.yaml").write_text("hijacked: true\n")
        result = await restore_config_backup(_hass(config), {"timestamp": "../includes"})
        assert "Invalid backup timestamp" in result["content"][0]["text"]
        assert (config / "configuration.yaml").read_text() == "homeassistant:\n"

    async def test_absolute_timestamp_rejected(self, layout):
        config, _, outside = layout
        (config / "mcp_backups" / _TS).mkdir(parents=True)
        (outside / "configuration.yaml").write_text("hijacked: true\n")
        result = await restore_config_backup(_hass(config), {"timestamp": str(outside)})
        assert "Invalid backup timestamp" in result["content"][0]["text"]
        assert (config / "configuration.yaml").read_text() == "homeassistant:\n"

    async def test_symlinked_snapshot_dir_rejected(self, layout):
        config, _, outside = layout
        (config / "mcp_backups").mkdir()
        (config / "mcp_backups" / _TS).symlink_to(outside, target_is_directory=True)
        (outside / "configuration.yaml").write_text("hijacked: true\n")
        # Named explicitly, the link is refused. Picked as "latest", it is not a
        # candidate at all, so there is nothing to restore.
        result = await restore_config_backup(_hass(config), {"timestamp": _TS})
        assert "outside the backup folder" in result["content"][0]["text"]
        result = await restore_config_backup(_hass(config), {})
        assert "No backups found" in result["content"][0]["text"]
        assert (config / "configuration.yaml").read_text() == "homeassistant:\n"

    async def test_restore_never_writes_secrets(self, layout):
        config, _, _ = layout
        snap = config / "mcp_backups" / _TS
        snap.mkdir(parents=True)
        (snap / "configuration.yaml").write_text("restored: true\n")
        (snap / "secrets.yaml").write_text("api_key: PLANTED\n")
        await restore_config_backup(_hass(config), {"timestamp": _TS})
        assert (config / "secrets.yaml").read_text() == "api_key: SECRET\n"
        assert (config / "configuration.yaml").read_text() == "restored: true\n"

    async def test_restore_skips_symlinked_file_in_snapshot(self, layout):
        config, _, outside = layout
        snap = config / "mcp_backups" / _TS
        snap.mkdir(parents=True)
        (snap / "ok.yaml").write_text("ok: true\n")
        (outside / "configuration.yaml").write_text("hijacked: true\n")
        (snap / "configuration.yaml").symlink_to(outside / "configuration.yaml")
        await restore_config_backup(_hass(config), {"timestamp": _TS})
        assert (config / "configuration.yaml").read_text() == "homeassistant:\n"
        assert (config / "ok.yaml").read_text() == "ok: true\n"


class TestImageFileAlias:
    async def test_image_symlink_to_secrets_refused(self, layout):
        config, _, _ = layout
        (config / "snap.jpg").symlink_to(config / "secrets.yaml")
        result = await get_image_file(_hass(config), {"path": "snap.jpg"})
        assert result["content"][0]["type"] == "text"
        assert "not a supported image type" in result["content"][0]["text"]

    async def test_image_symlink_outside_refused(self, layout):
        config, _, outside = layout
        (outside / "p.png").write_bytes(b"\x89PNG")
        (config / "p.png").symlink_to(outside / "p.png")
        result = await get_image_file(_hass(config), {"path": "p.png"})
        assert result["content"][0]["type"] == "text"

    async def test_image_hardlink_to_secrets_refused(self, layout):
        """A hard link has no target to resolve; only its inode gives it away."""
        config, _, _ = layout
        os.link(config / "secrets.yaml", config / "snap.jpg")
        result = await get_image_file(_hass(config), {"path": "snap.jpg"})
        assert result["content"][0]["type"] == "text"
        assert "hard link" in result["content"][0]["text"]


# Backup and restore: snapshots never hold secrets or files from outside config, a
# restore never writes through a link, and 'mcp_backups' is a real directory in config.


def _snapshots(config: Path) -> list[Path]:
    root = config / "mcp_backups"
    return sorted(d for d in root.iterdir() if d.is_dir()) if root.is_dir() else []


def _snapshot_texts(config: Path) -> str:
    return "".join(f.read_text() for snap in _snapshots(config) for f in snap.iterdir())


class TestHardlinkAlias:
    def test_hardlink_to_secrets_rejected(self, layout):
        config, _, _ = layout
        os.link(config / "secrets.yaml", config / "hard.yaml")
        with pytest.raises(ValueError, match="hard link"):
            _resolve_safe(_hass(config), "hard.yaml")

    async def test_hardlink_to_secrets_not_readable(self, layout):
        config, _, _ = layout
        os.link(config / "secrets.yaml", config / "hard.yaml")
        result = await get_config_file(_hass(config), {"filename": "hard.yaml"})
        assert "SECRET" not in result["content"][0]["text"]


@patch(
    "custom_components.mcp_server_http_transport.tools.config_files._run_config_check",
    new=AsyncMock(return_value={"valid": True, "errors": []}),
)
class TestBackupSourceAlias:
    """A snapshot must never hold secrets or files from outside config."""

    async def test_symlink_alias_to_secrets_not_backed_up(self, layout):
        config, _, _ = layout
        (config / "notes.yaml").symlink_to(config / "secrets.yaml")
        result = await backup_config_files(_hass(config), {})
        text = result["content"][0]["text"]
        assert "SECRET" not in _snapshot_texts(config)
        assert not (_snapshots(config)[0] / "notes.yaml").exists()
        assert "Skipped" in text and "notes.yaml" in text

    async def test_implicit_backup_on_save_holds_no_secrets(self, layout):
        config, _, _ = layout
        (config / "notes.yaml").symlink_to(config / "secrets.yaml")
        await save_config_file(
            _hass(config), {"filename": "configuration.yaml", "content": "homeassistant: {}\n"}
        )
        assert len(_snapshots(config)) == 1
        assert "SECRET" not in _snapshot_texts(config)

    async def test_symlink_outside_config_not_backed_up(self, layout):
        config, _, outside = layout
        (config / "ext.yaml").symlink_to(outside / "x.yaml")
        await backup_config_files(_hass(config), {})
        assert not (_snapshots(config)[0] / "ext.yaml").exists()
        assert "outside: true" not in _snapshot_texts(config)

    async def test_symlink_to_non_yaml_not_backed_up(self, layout):
        config, _, _ = layout
        (config / ".storage").mkdir()
        (config / ".storage" / "auth").write_text('{"refresh_tokens": ["TOKEN"]}')
        (config / "auth.yaml").symlink_to(config / ".storage" / "auth")
        await backup_config_files(_hass(config), {})
        assert "TOKEN" not in _snapshot_texts(config)

    async def test_hardlink_to_secrets_not_backed_up(self, layout):
        config, _, _ = layout
        os.link(config / "secrets.yaml", config / "hard.yaml")
        await backup_config_files(_hass(config), {})
        assert "SECRET" not in _snapshot_texts(config)

    async def test_legitimate_files_and_in_config_alias_backed_up(self, layout):
        """Positive case: regular files and an alias to an in-config YAML file are kept."""
        config, _, _ = layout
        (config / "includes").mkdir()
        (config / "includes" / "real.yaml").write_text("real: true\n")
        (config / "alias.yaml").symlink_to(config / "includes" / "real.yaml")
        result = await backup_config_files(_hass(config), {})
        snap = _snapshots(config)[0]
        assert sorted(f.name for f in snap.iterdir()) == [
            "alias.yaml",
            "automations.yaml",
            "configuration.yaml",
        ]
        assert (snap / "alias.yaml").read_text() == "real: true\n"
        assert "Skipped" not in result["content"][0]["text"]


@patch(
    "custom_components.mcp_server_http_transport.tools.config_files._run_config_check",
    new=AsyncMock(return_value={"valid": True, "errors": []}),
)
class TestRestoreDestination:
    """Restore must not write through a destination link."""

    def _snapshot(self, config: Path, **files: str) -> None:
        snap = config / "mcp_backups" / _TS
        snap.mkdir(parents=True)
        for name, content in files.items():
            (snap / f"{name}.yaml").write_text(content)

    async def test_symlink_destination_outside_not_written(self, layout):
        config, _, outside = layout
        self._snapshot(config, ext="snap: true\n", configuration="restored: true\n")
        (config / "ext.yaml").symlink_to(outside / "x.yaml")
        result = await restore_config_backup(_hass(config), {"timestamp": _TS})
        text = result["content"][0]["text"]
        assert (outside / "x.yaml").read_text() == "outside: true\n"
        assert (config / "ext.yaml").is_symlink()
        assert "ext.yaml" in text and "symlink" in text
        assert (config / "configuration.yaml").read_text() == "restored: true\n"

    async def test_symlink_alias_cannot_roll_back_secrets(self, layout):
        config, _, _ = layout
        self._snapshot(config, notes="api_key: OLD\n")
        (config / "notes.yaml").symlink_to(config / "secrets.yaml")
        await restore_config_backup(_hass(config), {"timestamp": _TS})
        assert (config / "secrets.yaml").read_text() == "api_key: SECRET\n"

    async def test_hardlink_destination_is_replaced_not_written_through(self, layout):
        config, _, _ = layout
        self._snapshot(config, notes="api_key: OLD\n")
        os.link(config / "secrets.yaml", config / "notes.yaml")
        await restore_config_backup(_hass(config), {"timestamp": _TS})
        assert (config / "secrets.yaml").read_text() == "api_key: SECRET\n"
        assert (config / "notes.yaml").read_text() == "api_key: OLD\n"
        assert not list(config.glob(".*.mcp_tmp"))

    async def test_backup_then_restore_round_trip(self, layout):
        """Positive case: a normal snapshot restores over regular files."""
        config, _, _ = layout
        (config / "extra.yaml").write_text("extra: 1\n")
        await backup_config_files(_hass(config), {})
        ts = _snapshots(config)[0].name
        (config / "configuration.yaml").write_text("broken: true\n")
        (config / "extra.yaml").write_text("extra: 2\n")
        result = await restore_config_backup(_hass(config), {"timestamp": ts})
        assert "Restored 3 files" in result["content"][0]["text"]
        assert (config / "configuration.yaml").read_text() == "homeassistant:\n"
        assert (config / "extra.yaml").read_text() == "extra: 1\n"
        assert (config / "secrets.yaml").read_text() == "api_key: SECRET\n"


@patch(
    "custom_components.mcp_server_http_transport.tools.config_files._run_config_check",
    new=AsyncMock(return_value={"valid": True, "errors": []}),
)
class TestSymlinkedBackupRoot:
    """'mcp_backups' itself must be a real directory inside config."""

    @pytest.fixture
    def linked(self, layout):
        config, _, outside = layout
        (config / "mcp_backups").symlink_to(outside, target_is_directory=True)
        return config, outside

    async def test_restore_refused(self, linked):
        config, outside = linked
        (outside / _TS).mkdir()
        (outside / _TS / "configuration.yaml").write_text("hijacked: true\n")
        result = await restore_config_backup(_hass(config), {"timestamp": _TS})
        assert "symlink" in result["content"][0]["text"]
        assert (config / "configuration.yaml").read_text() == "homeassistant:\n"

    async def test_in_config_link_refused(self, layout):
        """Even a link to a folder inside config, whose snapshots the file tools could edit."""
        config, _, _ = layout
        (config / "includes" / _TS).mkdir(parents=True)
        (config / "includes" / _TS / "configuration.yaml").write_text("planted: true\n")
        (config / "mcp_backups").symlink_to(config / "includes", target_is_directory=True)
        result = await restore_config_backup(_hass(config), {"timestamp": _TS})
        assert "symlink" in result["content"][0]["text"]
        assert (config / "configuration.yaml").read_text() == "homeassistant:\n"

    async def test_restore_refused_without_pre_restore_snapshot(self, linked):
        """Restore checks the folder itself, not only via the pre-restore snapshot."""
        config, outside = linked
        (outside / _TS).mkdir()
        (outside / _TS / "configuration.yaml").write_text("hijacked: true\n")
        with patch(
            "custom_components.mcp_server_http_transport.tools.config_files._create_backup_sync",
            new=Mock(return_value=None),
        ):
            result = await restore_config_backup(_hass(config), {"timestamp": _TS})
        assert "symlink" in result["content"][0]["text"]
        assert (config / "configuration.yaml").read_text() == "homeassistant:\n"

    async def test_restore_latest_refused(self, linked):
        config, outside = linked
        (outside / _TS).mkdir()
        (outside / _TS / "configuration.yaml").write_text("hijacked: true\n")
        await restore_config_backup(_hass(config), {})
        assert (config / "configuration.yaml").read_text() == "homeassistant:\n"

    async def test_backup_refused(self, linked):
        config, outside = linked
        result = await backup_config_files(_hass(config), {})
        assert "symlink" in result["content"][0]["text"]
        assert list(outside.iterdir()) == [outside / "x.yaml"]

    async def test_save_refused_without_writing_outside(self, linked):
        config, outside = linked
        result = await save_config_file(
            _hass(config), {"filename": "configuration.yaml", "content": "changed: true\n"}
        )
        assert "symlink" in result["content"][0]["text"]
        assert list(outside.iterdir()) == [outside / "x.yaml"]
        assert (config / "configuration.yaml").read_text() == "homeassistant:\n"

    async def test_cleanup_refused(self, linked):
        config, outside = linked
        old = outside / "2020-01-01_10-00-00-000000"
        old.mkdir()
        result = await cleanup_config_backups(_hass(config), {})
        assert "symlink" in result["content"][0]["text"]
        assert old.is_dir()

    async def test_list_refused(self, linked):
        config, outside = linked
        (outside / _TS).mkdir()
        (outside / _TS / "configuration.yaml").write_text("x: 1\n")
        result = await list_config_backups(_hass(config), {})
        assert _TS not in result["content"][0]["text"]


# Each case below needs a link that someone with filesystem access planted in
# advance; none can be created through the tools.

_CHECK_OK = patch(
    "custom_components.mcp_server_http_transport.tools.config_files._run_config_check",
    new=AsyncMock(return_value={"valid": True, "errors": []}),
)


def _predicted_temp_names():
    """Make mkstemp try 'feedface' first, then 'cafebabe'."""
    return patch("tempfile._get_candidate_names", return_value=iter(["feedface", "cafebabe"]))


@_CHECK_OK
class TestAtomicWriteTempName:
    """The save temp file must not follow a link planted at its name."""

    async def test_symlink_at_old_fixed_temp_name_not_followed(self, layout):
        config, _, outside = layout
        (config / ".configuration.yaml.mcp_tmp").symlink_to(outside / "x.yaml")
        result = await save_config_file(
            _hass(config), {"filename": "configuration.yaml", "content": "agent: bytes\n"}
        )
        assert "Successfully saved" in result["content"][0]["text"]
        assert (outside / "x.yaml").read_text() == "outside: true\n"
        assert not (config / "configuration.yaml").is_symlink()
        assert (config / "configuration.yaml").read_text() == "agent: bytes\n"

    async def test_hardlink_at_old_fixed_temp_name_not_written_through(self, layout):
        config, _, _ = layout
        os.link(config / "secrets.yaml", config / ".configuration.yaml.mcp_tmp")
        result = await save_config_file(
            _hass(config), {"filename": "configuration.yaml", "content": "agent: bytes\n"}
        )
        assert "Successfully saved" in result["content"][0]["text"]
        assert (config / "secrets.yaml").read_text() == "api_key: SECRET\n"
        assert (config / "configuration.yaml").read_text() == "agent: bytes\n"

    async def test_batch_save_hardlink_at_old_fixed_temp_name(self, layout):
        config, _, _ = layout
        os.link(config / "secrets.yaml", config / ".extra.yaml.mcp_tmp")
        await batch_edit_config_files(
            _hass(config), {"saves": [{"filename": "extra.yaml", "content": "agent: bytes\n"}]}
        )
        assert (config / "secrets.yaml").read_text() == "api_key: SECRET\n"
        assert (config / "extra.yaml").read_text() == "agent: bytes\n"

    async def test_link_at_predicted_temp_name_skipped_not_followed(self, layout):
        """Even if the random name were guessed, O_EXCL skips the planted link."""
        config, _, outside = layout
        (config / ".configuration.yaml.feedface.mcp_tmp").symlink_to(outside / "x.yaml")
        with _predicted_temp_names():
            result = await save_config_file(
                _hass(config), {"filename": "configuration.yaml", "content": "agent: bytes\n"}
            )
        assert "Successfully saved" in result["content"][0]["text"]
        assert (outside / "x.yaml").read_text() == "outside: true\n"
        assert not (config / "configuration.yaml").is_symlink()
        assert (config / "configuration.yaml").read_text() == "agent: bytes\n"
        # The planted link is not ours to remove, and the second name was used and renamed.
        assert (config / ".configuration.yaml.feedface.mcp_tmp").is_symlink()
        assert not (config / ".configuration.yaml.cafebabe.mcp_tmp").exists()

    async def test_hardlink_at_predicted_temp_name_not_written_through(self, layout):
        config, _, _ = layout
        os.link(config / "secrets.yaml", config / ".configuration.yaml.feedface.mcp_tmp")
        with _predicted_temp_names():
            result = await save_config_file(
                _hass(config), {"filename": "configuration.yaml", "content": "agent: bytes\n"}
            )
        assert "Successfully saved" in result["content"][0]["text"]
        assert (config / "secrets.yaml").read_text() == "api_key: SECRET\n"
        assert (config / "configuration.yaml").read_text() == "agent: bytes\n"

    async def test_new_file_mode_follows_umask(self, layout):
        """mkstemp makes 0600; a new file still gets 0666 minus the umask."""
        config, _, _ = layout
        old = os.umask(0o027)
        try:
            await save_config_file(_hass(config), {"filename": "fresh.yaml", "content": "a: 1\n"})
        finally:
            os.umask(old)
        assert (config / "fresh.yaml").stat().st_mode & 0o777 == 0o640

    async def test_temp_file_removed_when_replace_fails(self, layout):
        config, _, _ = layout
        with patch("os.replace", side_effect=OSError("rename failed")):
            result = await save_config_file(
                _hass(config), {"filename": "configuration.yaml", "content": "agent: bytes\n"}
            )
        assert "rename failed" in result["content"][0]["text"]
        assert not list(config.glob(".*.mcp_tmp"))
        assert (config / "configuration.yaml").read_text() == "homeassistant:\n"

    async def test_existing_file_mode_kept(self, layout):
        config, _, _ = layout
        (config / "private.yaml").write_text("a: 1\n")
        (config / "private.yaml").chmod(0o600)
        await save_config_file(_hass(config), {"filename": "private.yaml", "content": "a: 2\n"})
        assert (config / "private.yaml").stat().st_mode & 0o777 == 0o600
        assert (config / "private.yaml").read_text() == "a: 2\n"


@_CHECK_OK
class TestRestoreHardlinkSource:
    """Restore must not turn a hard link in a snapshot into a plain copy."""

    async def test_hardlink_to_secrets_in_snapshot_not_restored(self, layout):
        config, _, _ = layout
        snap = config / "mcp_backups" / _TS
        snap.mkdir(parents=True)
        (snap / "configuration.yaml").write_text("restored: true\n")
        os.link(config / "secrets.yaml", snap / "notes.yaml")
        result = await restore_config_backup(_hass(config), {"timestamp": _TS})
        text = result["content"][0]["text"]
        assert not (config / "notes.yaml").exists()
        assert "notes.yaml" in text and "hard link" in text
        assert (config / "configuration.yaml").read_text() == "restored: true\n"
        reread = await get_config_file(_hass(config), {"filename": "notes.yaml"})
        assert "SECRET" not in reread["content"][0]["text"]


@_CHECK_OK
class TestSymlinkedParentDir:
    """A write or delete must not land outside config through a linked parent."""

    @pytest.fixture
    def via_parent(self, layout):
        """config/out -> outside, and outside/y.yaml -> config/real.yaml."""
        config, _, outside = layout
        (config / "real.yaml").write_text("real: true\n")
        (config / "out").symlink_to(outside, target_is_directory=True)
        (outside / "y.yaml").symlink_to(config / "real.yaml")
        return config, outside

    def test_resolve_safe_refuses_outside_parent(self, via_parent):
        config, _ = via_parent
        with pytest.raises(ValueError, match="parent directory"):
            _resolve_safe(_hass(config), "out/y.yaml")

    async def test_save_through_linked_parent_refused(self, via_parent):
        config, outside = via_parent
        result = await save_config_file(
            _hass(config), {"filename": "out/y.yaml", "content": "agent: bytes\n"}
        )
        assert "Error saving config file" in result["content"][0]["text"]
        assert (outside / "y.yaml").is_symlink()
        assert (config / "real.yaml").read_text() == "real: true\n"
        assert sorted(p.name for p in outside.iterdir()) == ["x.yaml", "y.yaml"]

    async def test_save_through_outside_link_that_leads_back_refused(self, layout):
        """config/a -> outside, outside/b -> config/sub: the parent resolves inside
        config, but the path leaves it on the way, so it is refused too."""
        config, _, outside = layout
        (config / "sub").mkdir()
        (config / "a").symlink_to(outside, target_is_directory=True)
        (outside / "b").symlink_to(config / "sub", target_is_directory=True)
        with pytest.raises(ValueError, match="'a' is a symlink to a folder outside config"):
            _resolve_safe(_hass(config), "a/b/z.yaml")
        result = await save_config_file(
            _hass(config), {"filename": "a/b/z.yaml", "content": "agent: bytes\n"}
        )
        assert "Error saving config file" in result["content"][0]["text"]
        assert not (config / "sub" / "z.yaml").exists()

    async def test_delete_through_linked_parent_refused(self, via_parent):
        config, outside = via_parent
        result = await delete_config_file(_hass(config), {"filename": "out/y.yaml"})
        assert "Error deleting config file" in result["content"][0]["text"]
        assert (outside / "y.yaml").is_symlink()

    async def test_batch_delete_through_linked_parent_refused(self, via_parent):
        config, outside = via_parent
        result = await batch_edit_config_files(_hass(config), {"deletes": ["out/y.yaml"]})
        assert "Error in deletes" in result["content"][0]["text"]
        assert (outside / "y.yaml").is_symlink()

    async def test_in_config_linked_dir_still_writable(self, layout):
        """Positive case: a linked folder that stays inside config keeps working."""
        config, _, _ = layout
        (config / "includes").mkdir()
        (config / "inc").symlink_to(config / "includes", target_is_directory=True)
        result = await save_config_file(
            _hass(config), {"filename": "inc/t.yaml", "content": "t: 1\n"}
        )
        assert "Successfully saved" in result["content"][0]["text"]
        assert (config / "includes" / "t.yaml").read_text() == "t: 1\n"

    async def test_new_file_in_missing_subdir_still_reports_missing_dir(self, layout):
        config, _, _ = layout
        result = await save_config_file(
            _hass(config), {"filename": "nope/t.yaml", "content": "t: 1\n"}
        )
        assert "does not exist" in result["content"][0]["text"]


_OLD_TS = "2020-01-01_10-00-00-000000"
_OLD_TS2 = "2020-01-02_10-00-00-000000"


@_CHECK_OK
class TestSymlinkedSnapshotDir:
    """A symlinked snapshot folder inside a real mcp_backups is not a snapshot."""

    async def test_list_skips_symlinked_snapshot(self, layout):
        config, _, outside = layout
        (config / "mcp_backups").mkdir()
        (config / "mcp_backups" / _TS).symlink_to(outside, target_is_directory=True)
        result = await list_config_backups(_hass(config), {})
        text = result["content"][0]["text"]
        assert _TS not in text and "x.yaml" not in text

    async def test_cleanup_skips_symlinked_snapshot_and_finishes(self, layout):
        config, _, outside = layout
        root = config / "mcp_backups"
        (root / _OLD_TS2).mkdir(parents=True)
        (root / _OLD_TS2 / "a.yaml").write_text("a: 1\n")
        (root / _OLD_TS).symlink_to(outside, target_is_directory=True)
        result = await cleanup_config_backups(_hass(config), {"older_than_days": 1})
        text = result["content"][0]["text"]
        assert "Deleted 1" in text and _OLD_TS2 in text
        assert not (root / _OLD_TS2).exists()
        assert (outside / "x.yaml").read_text() == "outside: true\n"

    async def test_restore_refuses_snapshot_linked_inside_backup_folder(self, layout):
        config, _, _ = layout
        root = config / "mcp_backups"
        (root / _OLD_TS).mkdir(parents=True)
        (root / _OLD_TS / "configuration.yaml").write_text("old: true\n")
        (root / _TS).symlink_to(root / _OLD_TS, target_is_directory=True)
        result = await restore_config_backup(_hass(config), {"timestamp": _TS})
        assert "symlink" in result["content"][0]["text"]
        assert (config / "configuration.yaml").read_text() == "homeassistant:\n"

    async def test_restore_latest_skips_symlinked_newest(self, layout):
        config, _, _ = layout
        root = config / "mcp_backups"
        (root / _OLD_TS).mkdir(parents=True)
        (root / _OLD_TS / "configuration.yaml").write_text("old: true\n")
        (root / "other").mkdir()
        (root / "other" / "configuration.yaml").write_text("linked: true\n")
        (root / _TS).symlink_to(root / "other", target_is_directory=True)
        result = await restore_config_backup(_hass(config), {})
        assert _OLD_TS in result["content"][0]["text"]
        # The newest real snapshot is restored; the symlinked one is skipped.
        assert (config / "configuration.yaml").read_text() == "old: true\n"
