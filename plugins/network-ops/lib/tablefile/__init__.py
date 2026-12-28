# ============================================================
# Package:      tablefile
# Purpose:      Tables a person opens in Excel: a workbook sheet with a bold frozen header, filters,
#               column widths and links, or a CSV when the Excel package (openpyxl) is missing. Text
#               is never a formula in either.
# Usage:        import tablefile
#               xl = tablefile.openpyxl()                  # None: not installed, write CSVs
#               tablefile.sheet(wb, "Findings", COLUMNS, rows, widths={"Title": 40}, links={"Advisory"})
#               tablefile.write_csv(path, COLUMNS, rows)
# Author:       G Talks Tech
# Notes:        rows are mappings by column name. Text that starts like a formula (= + - @) stays text
#               (OWASP CSV injection). Links are https only. The caller masks device output, and
#               decides what to do when the file can't be written (it may be open in Excel).
# ============================================================
import csv
import re

CELL_MAX = 32000                          # Excel holds at most 32,767 characters in a cell
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
_ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")   # control characters a workbook cell refuses


def openpyxl():
    """The openpyxl module, or None when it is not installed."""
    try:
        import openpyxl as module
    except ImportError:
        return None
    return module


def cell_text(v):
    """A cell's value: numbers stay numbers, text is cut to what a cell holds."""
    if v is None:
        return ""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return v
    s = _ILLEGAL.sub(" ", str(v))
    return s if len(s) <= CELL_MAX else s[:CELL_MAX - 20] + " ... (cut; see JSON)"


def csv_safe(v):
    """A CSV cell that a spreadsheet opens as text, never as a formula (OWASP CSV injection),
    leading spaces included: a spreadsheet may trim them before it reads the cell."""
    v = cell_text(v)
    return "'" + v if isinstance(v, str) and v.lstrip(" ").startswith(FORMULA_START) else v


def write_csv(path, columns, rows):
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:     # the BOM lets Excel read UTF-8
        w = csv.writer(fh)
        w.writerow(columns)
        for r in rows:
            w.writerow([csv_safe(r.get(k)) for k in columns])
    return path


def sheet(wb, title, columns, rows, widths=None, links=(), header=None, fills=None):
    """Add one sheet. header: the header row's fill color (white text on it). fills: {column: {value:
    color}}, a fill for the cells of a column that hold that value."""
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    def paint(color):
        return PatternFill("solid", start_color=color, end_color=color)
    ws = wb.create_sheet(title)
    ws.append(list(columns))
    for cell in ws[1]:
        cell.font = Font(name="Calibri", bold=True, color="FFFFFF") if header else Font(bold=True)
        if header:
            cell.fill = paint(header)
            cell.alignment = Alignment(wrap_text=True, vertical="center")
    for r in rows:
        ws.append([""] * len(columns))
        row = ws.max_row
        for i, k in enumerate(columns, 1):
            cell = ws.cell(row=row, column=i)
            v = cell_text(r.get(k))
            if k in links and isinstance(v, str) and v.startswith("https://"):
                cell.value = v
                cell.hyperlink = v
                cell.style = "Hyperlink"
                if header:
                    cell.alignment = Alignment(wrap_text=True, vertical="top")
                continue
            cell.value = v
            if isinstance(v, str):
                cell.data_type = "s"            # text that starts with '=' is not a formula
            cell.alignment = Alignment(wrap_text=True, vertical="top")
            color = (fills or {}).get(k, {}).get(v)
            if color:
                cell.fill = paint(color)
    for i, k in enumerate(columns, 1):
        ws.column_dimensions[get_column_letter(i)].width = (widths or {}).get(k, 18)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(columns))}{max(ws.max_row, 1)}"
    return ws
