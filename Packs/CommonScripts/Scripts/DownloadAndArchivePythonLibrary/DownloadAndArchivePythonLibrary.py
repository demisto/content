import re
import subprocess
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

PACKAGE_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
VERSION_SPECIFIER = r"(?:===|==|!=|~=|>=|<=|>|<)[A-Za-z0-9.*+!]+"
LIBRARY_NAME_PATTERN = re.compile(
    rf"{PACKAGE_NAME}(?:\[{PACKAGE_NAME}(?:,{PACKAGE_NAME})*\])?(?:{VERSION_SPECIFIER}(?:,{VERSION_SPECIFIER})*)?"
)


def validate_library_name(library_name: str) -> None:
    """Ensures the library name is a single package name, optionally with extras and version specifiers."""
    if not LIBRARY_NAME_PATTERN.fullmatch(library_name or ""):
        raise DemistoException(
            f"Invalid library name: '{library_name}'. Provide a single package name, optionally with extras "
            "and version specifiers (for example: requests, requests[socks] or requests==2.31.0)."
        )


def installLibrary(dir_path: Path, library_name: str) -> str:
    validate_library_name(library_name)
    # Install the package using pip
    demisto.debug(f"Running in {dir_path=}, {library_name=}")
    cmd = ["python3", "-m", "pip", "install", "--target", str(dir_path), "--", library_name]
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stdout, stderr = process.communicate()
    demisto.debug(f"returned code: {process.returncode}")
    if process.returncode != 0:
        raise DemistoException(f"Failed to install the {library_name} library: {stderr.decode('utf-8')}")

    # Create a zip file with maximum compression level, outside the folder being archived
    with TemporaryDirectory(prefix="archive") as archive_dir:
        zip_path = Path(archive_dir) / (library_name + ".zip")
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zip_file:  # pylint: disable=E1101
            for root, _dirs, files in os.walk(dir_path):
                for file in files:
                    demisto.debug(f"{root=}, {file=}")
                    file_path = Path(root) / file
                    # Ensure the folder inside the ZIP file is named 'python'
                    arcname = Path("python") / file_path.relative_to(dir_path)
                    zip_file.write(file_path, arcname=arcname)
                    demisto.debug("Updated file")

        # Read the zip file contents
        with open(zip_path, "rb") as zip_file:
            zip_content = zip_file.read()

    return fileResult(library_name + ".zip", zip_content)


def main():
    args = demisto.args()
    library_name = args.get("library_name")
    try:
        with TemporaryDirectory(prefix="python") as target_dir:
            demisto.debug("Starting installing library.")
            result = installLibrary(Path(target_dir), library_name)
        return_results(result)

    except Exception as e:
        return_error(f"An error occurred: {e!s}")


if __name__ in ("__builtin__", "builtins"):
    main()
