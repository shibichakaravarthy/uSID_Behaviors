"""Markdown rendering shared by the report writers.

Small on purpose. Only the two constructs that appeared more than once are here
- a bullet list with a stated placeholder for "nothing", and a table - because
a report that silently omits an empty section reads as though the question was
never asked.
"""


EMPTY = "_Nothing recorded._"


def bullets(items, empty=EMPTY):
    """A bullet list, or a placeholder line when there is nothing to list."""
    if not items:
        return [empty]
    lines = []
    for item in items:
        lines.append("- " + str(item))
    return lines


def table(headers, rows, empty=None):
    """A pipe table, or `empty` as a single line when there are no rows."""
    if not rows:
        if empty is None:
            return []
        return [empty, ""]

    lines = ["| " + " | ".join(headers) + " |"]
    lines.append("| " + " | ".join(["---"] * len(headers)) + " |")
    for row in rows:
        cells = []
        for cell in row:
            # A literal pipe inside a cell would end it early.
            cells.append(str(cell).replace("|", "\\|"))
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("")
    return lines
