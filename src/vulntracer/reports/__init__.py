"""Turn a report into text. All formats show the same findings."""

from enum import StrEnum

from ..report import Report
from .html import render_html
from .markdown import render_markdown
from .terminal import render_terminal


class Format(StrEnum):
    TERMINAL = "terminal"
    MARKDOWN = "markdown"
    HTML = "html"
    JSON = "json"


def render(report: Report, kind: str) -> str:
    match Format(kind):
        case Format.TERMINAL:
            return render_terminal(report)
        case Format.MARKDOWN:
            return render_markdown(report)
        case Format.HTML:
            return render_html(report)
        case Format.JSON:
            return report.model_dump_json(indent=2)
