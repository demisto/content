import ftplib
import uuid
from pathlib import Path

import demistomock as demisto
import FTP as ftp_integration
import pytest

INVESTIGATION_ID = "1"  # value returned by demistomock.investigation()
REMOTE_DIR = "/srv"
LEGACY_STAGING_DIR = Path("/tmp")  # where ftp-get used to stage downloads


class FakeFTP:
    """Stand-in for ftplib.FTP that serves `chunks` on RETR, or raises `retr_error` after serving them."""

    def __init__(self, chunks: list[bytes], retr_error: Exception | None = None):
        self.chunks = chunks
        self.retr_error = retr_error
        self.commands: list[str] = []

    def __enter__(self) -> "FakeFTP":
        return self

    def __exit__(self, *exc_info) -> None:
        pass

    def connect(self, host: str, port: int) -> None:
        pass

    def login(self, user: str, passwd: str) -> None:
        pass

    def retrbinary(self, cmd: str, callback, blocksize: int = 8192, rest=None) -> str:
        self.commands.append(cmd)
        for chunk in self.chunks:
            callback(chunk)
        if self.retr_error:
            raise self.retr_error
        return "226 Transfer complete."


@pytest.fixture
def work_dir(tmp_path: Path, monkeypatch) -> Path:
    """Run each test from an isolated working directory, where war-room files are written."""
    directory = tmp_path / "work"
    directory.mkdir()
    monkeypatch.chdir(directory)
    return directory


@pytest.fixture
def run_ftp_get(mocker, work_dir: Path):
    """Run the ftp-get command against a FakeFTP and return the results, errors, and the fake server."""

    def _run(file_name: str, chunks: list[bytes] | None = None, retr_error: Exception | None = None) -> dict:
        fake_ftp = FakeFTP(chunks if chunks is not None else [b"data"], retr_error)
        mocker.patch.object(
            demisto, "params", return_value={"host": "ftp.example.com", "credentials": {"identifier": "u", "password": "p"}}
        )
        mocker.patch.object(demisto, "command", return_value="ftp-get")
        mocker.patch.object(demisto, "args", return_value={"file_path": REMOTE_DIR, "file_name": file_name})
        mocker.patch.object(ftp_integration, "FTP", return_value=fake_ftp)
        results = mocker.patch.object(ftp_integration, "return_results")
        errors = mocker.patch.object(ftp_integration, "return_error")

        ftp_integration.main()

        return {
            "entries": [call.args[0] for call in results.call_args_list],
            "errors": [call.args[0] for call in errors.call_args_list],
            "ftp": fake_ftp,
        }

    return _run


def unique_name(suffix: str = ".txt") -> str:
    return f"ftp_test_{uuid.uuid4().hex}{suffix}"


def war_room_file(work_dir: Path, entry: dict) -> Path:
    return work_dir / f"{INVESTIGATION_ID}_{entry['FileID']}"


def test_ftp_get_downloads_file_to_war_room(run_ftp_get, work_dir: Path):
    """
    Given:
        - A file name with no directory components, served in several chunks.
    When:
        - Running ftp-get.
    Then:
        - The RETR command targets <file_path>/<file_name> on the server.
        - A single war-room file entry is returned with the original name and the full content.
    """
    file_name = unique_name()

    result = run_ftp_get(file_name, chunks=[b"first,", b"second,", b"third"])

    assert result["errors"] == []
    assert result["ftp"].commands == [f"RETR {REMOTE_DIR}/{file_name}"]
    assert len(result["entries"]) == 1
    entry = result["entries"][0]
    assert entry["File"] == file_name
    assert war_room_file(work_dir, entry).read_bytes() == b"first,second,third"


def test_ftp_get_file_name_with_parent_segments_writes_only_to_working_directory(run_ftp_get, work_dir: Path, tmp_path: Path):
    """
    Given:
        - A file_name with "../" segments that resolves to a path in another directory.
    When:
        - Running ftp-get.
    Then:
        - Nothing is written at the resolved path.
        - The war-room entry is named after the base name only.
        - The remote RETR path is unchanged.
    """
    target = tmp_path / "other_dir" / "report.txt"
    target.parent.mkdir()
    # /tmp/../.. resolves to "/" (also on macOS, where /tmp links to /private/tmp), so this reaches `target`.
    file_name = f"../..{target}"

    result = run_ftp_get(file_name, chunks=[b"remote content"])

    assert not target.exists()
    assert result["errors"] == []
    assert result["ftp"].commands == [f"RETR {REMOTE_DIR}/{file_name}"]
    entry = result["entries"][0]
    assert entry["File"] == "report.txt"
    assert war_room_file(work_dir, entry).read_bytes() == b"remote content"


def test_ftp_get_failed_download_does_not_modify_local_files(run_ftp_get, tmp_path: Path):
    """
    Given:
        - A file_name that resolves to an existing local file, and a server that rejects the RETR.
    When:
        - Running ftp-get.
    Then:
        - The existing file keeps its original content.
        - The error is reported.
    """
    target = tmp_path / "other_dir" / "existing"
    target.parent.mkdir()
    target.write_bytes(b"original content")

    result = run_ftp_get(f"../..{target}", chunks=[], retr_error=ftplib.error_perm("550 Failed to open file."))  # noqa: S321

    assert target.read_bytes() == b"original content"
    assert result["entries"] == []
    assert len(result["errors"]) == 1
    assert "550" in result["errors"][0]


@pytest.mark.parametrize("directory_prefix", ["sub/dir/", "/absolute/dir/"])
def test_ftp_get_file_name_with_directories_uses_base_name(run_ftp_get, work_dir: Path, directory_prefix: str):
    """
    Given:
        - A file_name that contains directory components.
    When:
        - Running ftp-get.
    Then:
        - The full value is still used in the remote RETR path.
        - The download succeeds and the war-room entry is named after the base name only.
    """
    base_name = unique_name()
    file_name = f"{directory_prefix}{base_name}"

    result = run_ftp_get(file_name, chunks=[b"content"])

    assert result["errors"] == []
    assert result["ftp"].commands == [f"RETR {REMOTE_DIR}/{file_name}"]
    entry = result["entries"][0]
    assert entry["File"] == base_name
    assert war_room_file(work_dir, entry).read_bytes() == b"content"


def test_ftp_get_preserves_binary_content(run_ftp_get, work_dir: Path):
    """
    Given:
        - A binary file that is not valid UTF-8.
    When:
        - Running ftp-get.
    Then:
        - The war-room file holds the exact bytes (the file used to be read back in text mode).
    """
    binary_content = b"\x89PNG\r\n\x1a\n\x00\xff\xfe" + bytes(range(256))

    result = run_ftp_get(unique_name(".png"), chunks=[binary_content])

    assert result["errors"] == []
    assert war_room_file(work_dir, result["entries"][0]).read_bytes() == binary_content


def test_ftp_get_leaves_no_staging_file(run_ftp_get, work_dir: Path):
    """
    Given:
        - A successful download.
    When:
        - Running ftp-get.
    Then:
        - No staging copy remains in /tmp, and the working directory holds only the war-room file.
    """
    file_name = unique_name()

    result = run_ftp_get(file_name)

    assert not (LEGACY_STAGING_DIR / file_name).exists()
    assert list(work_dir.iterdir()) == [war_room_file(work_dir, result["entries"][0])]


def test_ftp_get_removes_partial_file_on_failed_download(run_ftp_get, work_dir: Path):
    """
    Given:
        - A transfer that fails after part of the file was received.
    When:
        - Running ftp-get.
    Then:
        - The error is reported and no partial file is left behind.
    """
    file_name = unique_name()

    result = run_ftp_get(file_name, chunks=[b"partial"], retr_error=ftplib.error_temp("426 Connection closed."))  # noqa: S321

    assert result["entries"] == []
    assert len(result["errors"]) == 1
    assert not (LEGACY_STAGING_DIR / file_name).exists()
    assert list(work_dir.iterdir()) == []
