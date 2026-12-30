import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, mock_open, patch

import pytest
from CommonServerPython import DemistoException

# Import the functions from the script
from DownloadAndArchivePythonLibrary import installLibrary, main


class TestInstallLibrary(unittest.TestCase):
    @patch("DownloadAndArchivePythonLibrary.subprocess.Popen")
    @patch("DownloadAndArchivePythonLibrary.zipfile.ZipFile")
    @patch("DownloadAndArchivePythonLibrary.os.walk")
    @patch("DownloadAndArchivePythonLibrary.TemporaryDirectory")
    @patch("DownloadAndArchivePythonLibrary.open", new_callable=mock_open, read_data=b"test data")
    @patch("DownloadAndArchivePythonLibrary.fileResult")
    def test_installLibrary(self, mock_fileResult, mock_open, mock_temporary_directory, mock_os_walk, mock_zipfile, mock_popen):
        # Prepare
        mock_dir_path = Path("/fake/dir")
        mock_temporary_directory.return_value.__enter__.return_value = "/fake/archive"

        mock_popen_instance = MagicMock()
        mock_popen_instance.communicate.return_value = (b"success", b"")
        mock_popen_instance.returncode = 0
        mock_popen.return_value = mock_popen_instance

        mock_zipfile_instance = MagicMock()
        mock_zipfile.return_value.__enter__.return_value = mock_zipfile_instance

        mock_os_walk.return_value = [("/fake/dir", ("subdir",), ("file1.py", "file2.py"))]

        expected_result = {
            "Type": 3,
            "File": "fake_library.zip",
            "FileID": "fake_library.zip",
            "Contents": b"test data",
            "ContentsFormat": "text",
        }
        mock_fileResult.return_value = expected_result

        # Run
        result = installLibrary(mock_dir_path, "fake_library")

        # Check
        # Ensure subprocess was called with the correct command
        mock_popen.assert_called_once_with(
            ["python3", "-m", "pip", "install", "--target", str(mock_dir_path), "--", "fake_library"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # Ensure zipfile was created with the correct path and mode
        mock_zipfile.assert_called_once_with(
            Path("/fake/archive") / "fake_library.zip", "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
        )
        mock_temporary_directory.return_value.__exit__.assert_called_once()

        # Ensure files were added to the zip archive
        expected_arcnames = [Path("python") / "file1.py", Path("python") / "file2.py"]
        mock_zipfile_instance.write.assert_any_call(Path("/fake/dir/file1.py"), arcname=expected_arcnames[0])
        mock_zipfile_instance.write.assert_any_call(Path("/fake/dir/file2.py"), arcname=expected_arcnames[1])

        # Ensure the correct result is returned
        assert result == expected_result

    @patch("DownloadAndArchivePythonLibrary.installLibrary")
    @patch("DownloadAndArchivePythonLibrary.demisto.args")
    @patch("DownloadAndArchivePythonLibrary.return_results")
    @patch("DownloadAndArchivePythonLibrary.return_error")
    @patch("DownloadAndArchivePythonLibrary.Path")
    @patch("DownloadAndArchivePythonLibrary.TemporaryDirectory")
    def test_main_success(
        self, mock_temporary_directory, mock_path, mock_return_error, mock_return_results, mock_args, mock_installLibrary
    ):
        # Prepare
        mock_args.return_value = {"library_name": "fake_library"}
        mock_temporary_directory.return_value.__enter__.return_value = "/fake/dir"

        expected_result = {
            "Type": 3,
            "File": "fake_library.zip",
            "FileID": "fake_library.zip",
            "Contents": b"test data",
            "ContentsFormat": "text",
        }
        mock_installLibrary.return_value = expected_result

        # Run
        main()

        # Check
        mock_return_results.assert_called_once_with(expected_result)
        mock_return_error.assert_not_called()
        mock_temporary_directory.return_value.__exit__.assert_called_once()

    @patch("DownloadAndArchivePythonLibrary.installLibrary")
    @patch("DownloadAndArchivePythonLibrary.demisto.args")
    @patch("DownloadAndArchivePythonLibrary.return_results")
    @patch("DownloadAndArchivePythonLibrary.return_error")
    @patch("DownloadAndArchivePythonLibrary.Path")
    @patch("DownloadAndArchivePythonLibrary.TemporaryDirectory")
    def test_main_failure(
        self, mock_temporary_directory, mock_path, mock_return_error, mock_return_results, mock_args, mock_installLibrary
    ):
        # Prepare
        mock_args.return_value = {"library_name": "fake_library"}
        mock_temporary_directory.return_value.__enter__.return_value = "/fake/dir"

        mock_installLibrary.side_effect = Exception("Test Exception")

        # Run
        main()

        # Check
        mock_return_error.assert_called_once_with("An error occurred: Test Exception")
        mock_return_results.assert_not_called()
        mock_temporary_directory.return_value.__exit__.assert_called_once()


@pytest.mark.parametrize(
    "library_name",
    [
        "requests --index-url http://example.com:8888/simple",
        "requests --extra-index-url=http://example.com/simple",
        "requests\t--index-url\thttp://example.com/simple",
        "requests\n",
        "--index-url=http://example.com/simple",
        "-r requirements.txt",
        "-rrequirements.txt",
        "requests @ https://example.com/requests.tar.gz",
        "requests@https://example.com/requests.tar.gz",
        "git+https://example.com/repo.git",
        "./local_package",
        "/tmp/local_package",
        "../../local_package",
        "local\\package",
        "requests;python_version>'3'",
        "",
    ],
)
@patch("DownloadAndArchivePythonLibrary.subprocess.Popen")
def test_install_library_invalid_name(mock_popen, library_name, tmp_path):
    """
    Given:
        - A library_name value that is not a single package name (extra pip options, URLs, paths, etc.).
    When:
        - Calling installLibrary.
    Then:
        - A DemistoException is raised and pip is never executed.
    """
    mock_popen.return_value.communicate.return_value = (b"", b"")
    mock_popen.return_value.returncode = 0

    with pytest.raises(DemistoException, match="Invalid library name"):
        installLibrary(tmp_path, library_name)

    mock_popen.assert_not_called()


@pytest.mark.parametrize(
    "library_name",
    [
        "kubernetes",
        "requests==2.31.0",
        "requests[socks]",
        "requests[socks,security]>=2.0,<3",
        "kubernetes~=29.0",
        "zope.interface",
        "python-dateutil",
        "typing_extensions!=4.0.0",
        "pkg==1.0.0a1",
    ],
)
@patch("DownloadAndArchivePythonLibrary.subprocess.Popen")
def test_install_library_valid_name(mock_popen, library_name, tmp_path):
    """
    Given:
        - A valid package name, optionally with extras and version specifiers.
    When:
        - Calling installLibrary.
    Then:
        - pip is executed with the package name as a single argument placed after the end-of-options marker.
        - A zip file named after the library is returned.
    """
    mock_popen.return_value.communicate.return_value = (b"", b"")
    mock_popen.return_value.returncode = 0

    with patch("DownloadAndArchivePythonLibrary.fileResult", return_value={"File": "result"}) as mock_file_result:
        result = installLibrary(tmp_path, library_name)

    mock_popen.assert_called_once_with(
        ["python3", "-m", "pip", "install", "--target", str(tmp_path), "--", library_name],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert mock_file_result.call_args[0][0] == f"{library_name}.zip"
    assert result == {"File": "result"}


@patch("DownloadAndArchivePythonLibrary.fileResult")
@patch("DownloadAndArchivePythonLibrary.subprocess.Popen")
def test_install_library_archive_contents(mock_popen, mock_file_result, tmp_path, monkeypatch):
    """
    Given:
        - A target folder with files installed by pip.
    When:
        - Calling installLibrary.
    Then:
        - The archive contains exactly the installed files under 'python/', without an entry for the archive itself.
        - No temporary files are left behind.
    """
    temp_root = tmp_path / "temp_root"
    temp_root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp_root))
    target = tmp_path / "target"
    (target / "pkg").mkdir(parents=True)
    (target / "pkg" / "__init__.py").write_text("VALUE = 1\n")
    (target / "pkg-1.0.dist-info").mkdir()
    (target / "pkg-1.0.dist-info" / "METADATA").write_text("Name: pkg\n")
    mock_popen.return_value.communicate.return_value = (b"", b"")
    mock_popen.return_value.returncode = 0

    installLibrary(target, "pkg")

    file_name, zip_content = mock_file_result.call_args[0]
    assert file_name == "pkg.zip"
    returned_zip = tmp_path / file_name
    returned_zip.write_bytes(zip_content)
    with zipfile.ZipFile(returned_zip) as archive:
        assert set(archive.namelist()) == {"python/pkg/__init__.py", "python/pkg-1.0.dist-info/METADATA"}
    assert list(temp_root.iterdir()) == []


if __name__ == "__main__":
    unittest.main()
