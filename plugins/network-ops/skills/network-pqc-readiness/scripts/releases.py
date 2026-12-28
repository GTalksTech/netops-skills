# ============================================================
# Script:       releases.py
# Purpose:      Compare software releases as vendors write them: 17.09.04a, 17.9.4a, v7.6.1, 26.1, R82, R82.10.
# Author:       G Talks Tech
# ============================================================
import re

# Check Point writes R82: a number with no dot is a release only behind that R
_RELEASE = re.compile(r"(?:v?(?=\d+\.\d)|R)(\d+(?:\.\d+)*)(?:\.?([a-z]+\d*))?", re.I)


def _parts(m):
    nums = [int(n) for n in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()                          # 26.1 and 26.1.0 are the same release
    return nums, (m.group(2) or "").lower()


def is_release(text):
    """Whether the whole text is one release number."""
    return bool(isinstance(text, str) and _RELEASE.fullmatch(text.strip()))


def older(a, b):
    """Whether release a is older than release b. None when either can't be read as a release."""
    ma, mb = _RELEASE.match(str(a or "").strip()), _RELEASE.match(str(b or "").strip())
    return _parts(ma) < _parts(mb) if ma and mb else None


def same(a, b):
    """Whether two texts name the same release (17.09.04a and 17.9.4a do)."""
    return older(a, b) is False and older(b, a) is False


def named_in(release, text):
    """Whether the text names exactly this release: 26.1 is not named by 26.1.1 or 126.1."""
    r = re.escape(release.strip().lstrip("vV"))
    return bool(re.search(rf"(?<![\d.]){r}(?![\da-z])(?!\.\d)", str(text), re.I))
