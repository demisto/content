import re

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
MAX_LENGTH = 200


def check_inputs(values, required):
    """The first problem with the inputs, or "" when they are fine.

    The playbooks put vendor, product, entity and CVE inside a quoted phrase of a KOAT query, so a quote or a
    backslash could end the phrase and change the query. Those are refused rather than escaped.
    """
    for name in required:
        if not str(values.get(name) or "").strip():
            return f"{name} is required but empty."
    cve = str(values.get("cve") or "").strip()
    if cve and not CVE_RE.fullmatch(cve):
        return f"cve {cve!r} is not a CVE ID like CVE-2024-3400."
    for name in ("vendor", "product", "entity"):
        text = str(values.get(name) or "")
        if '"' in text or "\\" in text:
            return f"{name} must not contain quotes or backslashes."
        if len(text) > MAX_LENGTH:
            return f"{name} is longer than {MAX_LENGTH} characters."
    return ""


def run():
    args = demisto.args()
    values = {k: args.get(k) for k in ("cve", "vendor", "product", "entity", "inventory_json")}
    problem = check_inputs(values, [r.strip().lower() for r in argToList(args.get("required"))])
    outputs = {"Valid": "false" if problem else "true", "Problem": problem}
    readable = f"Inputs are not valid: {problem}" if problem else "Inputs are valid."
    return_results(CommandResults(outputs_prefix="KOAT.Inputs", outputs=outputs, readable_output=readable, raw_response=outputs))


def main():
    try:
        run()
    except Exception as err:
        return_error(f"Failed to execute KOATCheckInputs. Error: {err}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
