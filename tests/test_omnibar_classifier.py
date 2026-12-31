"""The search box's input classifier lives in app.js; exercise the real function through node."""

import json
import re
import shutil
import subprocess

import pytest

from oranfe.api.app import STATIC_DIR

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _classify(values):
    src = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    fn = re.search(r"function classifyOmnibar\(raw\) \{.*?\n  \}\n", src, re.S).group(0)
    script = (
        fn
        + f"\nconst out = {json.dumps(values)}.map(v => [v, classifyOmnibar(v).label]);"
        + "\nconsole.log(JSON.stringify(out));"
    )
    res = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    return dict(json.loads(res.stdout))


@pytest.mark.parametrize(
    "value",
    [
        "+2348012345678",
        "+234 801 234 5678",
        "08012345678",
        "0801 234 5678",
        "(0801) 234-5678",
        "2348012345678",
        "8012345678",
        "+1 (415) 555-0132",
    ],
)
def test_phone_numbers_in_common_formats_are_phones(value):
    assert _classify([value])[value] == "PHONE"


@pytest.mark.parametrize(
    "value, expected",
    [
        ("8.8.8.8", "PUBLIC IP"),
        ("192.168.0.1", "PUBLIC IP"),
        ("2001:db8::1", "PUBLIC IP"),
        ("name@example.com", "EMAIL"),
        ("example.com", "DOMAIN"),
        ("a" * 64, "SHA-256"),
        ("handle_name", "USERNAME"),
        ("12345", "USERNAME"),  # too short to be a phone number
        ("contact me at 4111 1111 1111 1111", "PII / TEXT"),
    ],
)
def test_other_inputs_are_not_mistaken_for_phones(value, expected):
    assert _classify([value])[value] == expected
