"""A single HTML file that can be opened or shared. It loads nothing from the internet."""

from jinja2 import Environment, PackageLoader, StrictUndefined

from ..report import Report
from . import wording

_ENVIRONMENT = Environment(
    loader=PackageLoader("vulntracer.reports", "."),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)


def _web_links(links: list[str]) -> list[str]:
    return [link for link in links if link.startswith(("https://", "http://"))]


def render_html(report: Report) -> str:
    template = _ENVIRONMENT.get_template("report.html.j2")
    return template.render(report=report, w=wording, web_links=_web_links)
