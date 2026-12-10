import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

import os
import shutil


def main():
    try:
        name = demisto.args().get("name", "")
        if name == "":
            raise Exception("The name parameter for the war room file entry was not provided")

        args = {"title": name, "description": "", "author": "", "source": ""}
        files = demisto.context().get("File", "")
        if files == "":
            raise Exception("No File key found in context for war room file entries")
        if isinstance(files, dict):
            files = [files]

        for file in files:
            title = args["title"]
            if file["Name"] == title:
                entry_id = file["EntryID"]
                break

        file_info = demisto.getFilePath(entry_id)
        file_path = file_info["path"]
        file_name = os.path.basename(file_info["name"])
        try:
            shutil.copy(file_path, file_name)
            with open(file_name, "rb") as f:
                text = f.read().decode("utf-8")
        finally:
            if os.path.isfile(file_name):
                os.remove(file_name)
        args["text"] = text

        execute_command("setIncident", {"customFields": {"anythingllmupload": json.dumps(args)}})
    except Exception as ex:
        demisto.error(traceback.format_exc())
        return_error(f"AnyLlmUploadFileEntry: error is - {ex}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
