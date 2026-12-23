# Tests for lib/tablefile: tables a person opens in Excel. The skills' own tests cover their sheets.
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tablefile  # noqa: E402

ROWS = [{"Name": "=1+1", "Count": 3, "Link": "https://example.com/a"}, {"Name": " @cmd", "Link": "file:///etc/passwd"}]
COLUMNS = ("Name", "Count", "Link")


def test_a_csv_cell_never_starts_a_formula(tmp_path):
    path = tablefile.write_csv(tmp_path / "t.csv", COLUMNS, ROWS)
    assert path.read_text(encoding="utf-8-sig").splitlines() == [
        "Name,Count,Link", "'=1+1,3,https://example.com/a", "' @cmd,,file:///etc/passwd"]


def test_a_sheet_keeps_formulas_as_text_and_links_only_https(tmp_path):
    xl = pytest.importorskip("openpyxl")
    wb = xl.Workbook()
    tablefile.sheet(wb, "T", COLUMNS, ROWS, {"Name": 40}, {"Link"}, header="2F4FB5", fills={"Count": {3: "FFF3CC"}})
    wb.save(tmp_path / "t.xlsx")
    ws = xl.load_workbook(tmp_path / "t.xlsx")["T"]
    assert (ws["A2"].value, ws["A2"].data_type, ws["B2"].value) == ("=1+1", "s", 3)
    assert ws["C2"].hyperlink.target == "https://example.com/a" and ws["C3"].hyperlink is None
    assert ws.freeze_panes == "A2" and ws.auto_filter.ref == "A1:C3" and ws.column_dimensions["A"].width == 40
    assert ws["B2"].fill.start_color.rgb.endswith("FFF3CC") and ws["A1"].font.bold


def test_a_cell_is_cut_to_what_excel_holds_and_loses_control_characters():
    assert len(tablefile.cell_text("x" * 40000)) <= 32767 and tablefile.cell_text("a\x00b") == "a b"


def test_a_missing_package_is_none(monkeypatch):
    monkeypatch.setitem(sys.modules, "openpyxl", None)
    assert tablefile.openpyxl() is None
