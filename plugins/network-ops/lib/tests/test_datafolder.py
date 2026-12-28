# Tests for lib/datafolder: the folder a skill keeps one network's data in. The skills' own tests
# cover the first-run question and the refusal through their commands.
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import datafolder  # noqa: E402


def test_a_choice_is_saved_and_read_back_keeping_comments_and_other_blocks(tmp_path):
    inv = tmp_path / "inventory.yaml"
    inv.write_text("# mine\nvuln_scan:\n  scan_folder: /a   # old\ndevices: []\n", encoding="utf-8")
    assert datafolder.save(inv, "pqc_readiness", "folder", tmp_path / "x") == (True, None)
    assert datafolder.save(inv, "pqc_readiness", "folder", tmp_path / "y") == (True, None)     # changed later
    text = inv.read_text(encoding="utf-8")
    assert text.startswith("# mine\nvuln_scan:\n  scan_folder: /a   # old\n")
    assert datafolder.configured(yaml.safe_load(text), "pqc_readiness", "folder") == tmp_path / "y"
    assert text.count("folder:") == 2


@pytest.mark.parametrize("block", ["relative/path", 7, ""])
def test_a_setting_that_is_not_an_absolute_path_is_refused(block):
    with pytest.raises(datafolder.FolderError):
        datafolder.configured({"b": {"k": block}}, "b", "k")
    with pytest.raises(datafolder.FolderError):
        datafolder.configured({"b": "text"}, "b", "k")


def test_a_folder_in_the_snapshot_repo_is_refused_however_it_is_written(tmp_path):
    repo = tmp_path / "snaps"
    repo.mkdir()
    for folder in (repo, repo / "x", tmp_path / "other" / ".." / "snaps" / "x"):
        with pytest.raises(datafolder.FolderError):
            datafolder.check(folder, repo, "scan", tmp_path / "ok")
    assert datafolder.check(tmp_path / "ok", repo, "scan", tmp_path / "ok") == []
    (tmp_path / "proj" / ".git").mkdir(parents=True)
    assert "keep it out of that repo's commits" in datafolder.check(tmp_path / "proj" / "x", repo, "scan", "")[0]
