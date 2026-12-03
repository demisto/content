import json
import re

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401


def version_key(version):
    """'14.1-73.41' -> [14, 1, 73, 41]. Returns [] when there are no numbers."""
    return [int(n) for n in re.findall(r"\d+", str(version or ""))]


def at_or_above(have, fixed):
    """True when version `have` is the same as or newer than `fixed`; missing trailing numbers count as 0."""
    size = max(len(have), len(fixed))
    return have + [0] * (size - len(have)) >= fixed + [0] * (size - len(fixed))


def pick_fixed(asset_version, fixed_versions):
    """The fixed build on the asset's own branch (same first two numbers), or None."""
    have = version_key(asset_version)
    for fixed in fixed_versions:
        key = version_key(fixed)
        if len(key) >= 2 and have[:2] == key[:2]:
            return fixed
    return None


def is_set(value):
    """Truthiness of an inventory field; the strings "false", "no", "0" and "" are not set."""
    if isinstance(value, str):
        return value.strip().lower() not in ("", "false", "no", "n", "0", "none", "null")
    return bool(value)


def word_in(needle, text):
    """Whole-word, case-insensitive match, so "ASA" does not match "Casablanca"."""
    return bool(re.search(rf"(?<![A-Za-z0-9]){re.escape(needle.strip())}(?![A-Za-z0-9])", str(text or ""), re.IGNORECASE))


def matches(asset, vendor, product):
    """Both the vendor and the product, when given, must match the asset's own fields."""
    if not vendor and not product:
        return False
    if product and not word_in(product, asset.get("product") or asset.get("name")):
        return False
    return not vendor or word_in(vendor, asset.get("vendor") or asset.get("product"))


def assess(asset, fixed_versions, precondition):
    """Status: Exposed, Vulnerable (precondition explicitly not met), Not vulnerable, or Unknown.

    Unknown means the asset cannot be ruled out: no fixed build is listed for its branch, or the
    precondition field is missing from the asset record.
    """
    fixed = pick_fixed(asset.get("version"), fixed_versions) if fixed_versions else None
    if fixed_versions and not fixed:
        return "Unknown", "no fixed build listed for this branch"
    if fixed and at_or_above(version_key(asset.get("version")), version_key(fixed)):
        return "Not vulnerable", f"at or above fixed build {fixed}"
    if precondition:
        if asset.get(precondition) is None:
            return "Unknown", f"{precondition} is missing from the asset record"
        if not is_set(asset[precondition]):
            return "Vulnerable", f"below fixed build {fixed}, but {precondition} is not set"
    return "Exposed", f"below fixed build {fixed}" if fixed else "version check not requested"


def exposure_match(inventory, vendor, product, fixed_versions, precondition):
    assets = []
    for asset in inventory:
        if not matches(asset, vendor, product):
            continue
        status, reason = assess(asset, fixed_versions, precondition)
        assets.append({**asset, "status": status, "reason": reason})
    exposed = [a for a in assets if a["status"] == "Exposed"]
    return {
        "Matched": len(assets),
        "ExposedCount": len(exposed),
        "ReviewCount": sum(1 for a in assets if a["status"] == "Unknown"),
        "InternetFacingExposed": sum(1 for a in exposed if is_set(a.get("internet_facing"))),
        "Assets": assets,
    }


def parse_inventory(raw):
    """The asset list from the inventory_json argument, with a readable error when it is not one.

    Accepts a JSON string, or a list that is already parsed (for example from context data).
    """
    if isinstance(raw, (list, dict)):
        inventory = [raw] if isinstance(raw, dict) else raw
    else:
        try:
            inventory = json.loads(raw)
        except (TypeError, ValueError) as err:
            raise DemistoException(f"inventory_json is not valid JSON: {err}")
    if not isinstance(inventory, list) or not all(isinstance(a, dict) for a in inventory):
        raise DemistoException("inventory_json must be a JSON list of asset objects.")
    return inventory


def run():
    args = demisto.args()
    if not args.get("vendor") and not args.get("product"):
        raise DemistoException("Provide a vendor or a product.")
    inventory = parse_inventory(args.get("inventory_json"))
    fixed_versions = argToList(args.get("fixed_versions"))
    result = exposure_match(
        inventory, args.get("vendor", ""), args.get("product", ""), fixed_versions, args.get("precondition", "")
    )
    table = tableToMarkdown(
        "Exposure match",
        result["Assets"],
        headers=["name", "product", "version", "internet_facing", "status", "reason"],
    )
    return_results(CommandResults(outputs_prefix="KOAT.Exposure", outputs=result, readable_output=table, raw_response=result))


def main():
    try:
        run()
    except Exception as err:
        return_error(f"Failed to execute KOATExposureMatch. Error: {err}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
