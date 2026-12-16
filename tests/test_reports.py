import datetime
import json

import pytest

from vulntracer.models import (
    AffectedRange,
    Analysis,
    Change,
    EolItem,
    Evidence,
    Finding,
    Outdated,
    Package,
    ParentCheck,
    ParentUpdate,
    Search,
    Severity,
    TargetCheck,
    Verdict,
)
from vulntracer.report import Report
from vulntracer.reports import render
from vulntracer.reports.terminal import render_terminal

HOSTILE = "<script>alert(1)</script> [red]x[/red] | \x1b[31m\x07 `code`\nnext"


def make_finding(
    name="lodash", advisory="GHSA-1", severity=Severity.HIGH, fixed="4.17.21", **extra
):
    package = Package(
        name=name, version="4.17.15", ecosystem="npm", locations=["web/package-lock.json"],
        direct=True,
    )  # fmt: skip
    return Finding(
        id=f"{advisory}:{name}@4.17.15", package=package, advisory_ids=[advisory, "CVE-2021-1"],
        summary=extra.pop("summary", "Command injection"), severity=severity, score=7.2,
        fixed_version=fixed, affected=[AffectedRange(fixed=fixed)],
        references=["https://example.com/a"], **extra,
    )  # fmt: skip


def make_report(*findings, **extra):
    return Report(
        project="demo", package_count=12, ecosystems={"npm": 12}, findings=list(findings), **extra
    )


FORMATS = ["terminal", "markdown", "html"]


@pytest.mark.parametrize("kind", FORMATS)
def test_every_finding_is_in_every_format(kind):
    findings = [make_finding(f"pkg{i}", f"GHSA-{i}") for i in range(30)]
    text = render(make_report(*findings), kind)

    for i in range(30):
        assert f"pkg{i}" in text
        assert f"GHSA-{i}" in text


@pytest.mark.parametrize("kind", FORMATS)
def test_shows_the_update_and_where_it_is(kind):
    text = render(make_report(make_finding()), kind)

    for part in ("4.17.15", "4.17.21", "web/package-lock.json", "Command injection", "high"):
        assert part in text.replace("High", "high")


@pytest.mark.parametrize("kind", FORMATS)
def test_says_when_there_is_no_fix(kind):
    assert "no fix" in render(make_report(make_finding(fixed=None)), kind).lower()


@pytest.mark.parametrize("kind", FORMATS)
def test_a_clean_result_says_what_was_checked(kind):
    text = render(make_report(), kind)

    assert "No known vulnerabilities" in text
    assert "12" in text


@pytest.mark.parametrize("kind", FORMATS)
def test_notices_outdated_and_end_of_life_are_shown(kind):
    package = Package(name="left-pad", version="1.0.0", ecosystem="npm", locations=["x"])
    report = make_report(
        notices=["Could not check foo"],
        outdated=[Outdated(package=package, latest="2.0.0", change="major", deprecated=True)],
        eol=[EolItem(label="Node.js", version="18", location=".nvmrc", ended=True,
                     date=datetime.date(2025, 4, 30))],
    )  # fmt: skip
    text = render(report, kind)

    for part in ("Could not check foo", "left-pad", "2.0.0", "deprecated", "Node.js", "2025-04-30"):
        assert part in text


@pytest.mark.parametrize("kind", FORMATS)
def test_shows_the_checked_ai_answer(kind):
    analysis = Analysis(
        verdict=Verdict.REACHABLE, explanation="Request data reaches template.",
        evidence=[Evidence(file="src/a.js", line=42, snippet="_.template(x)")],
        upgrade_notes="No breaking changes found.", effort="S",
    )  # fmt: skip
    text = render(make_report(make_finding(analysis=analysis)), kind)

    for part in ("Likely reachable", "Request data reaches template.", "src/a.js:42",
                 "No breaking changes found."):  # fmt: skip
        assert part in text


@pytest.mark.parametrize("kind", FORMATS)
def test_an_unreachable_answer_shows_the_searches_behind_it(kind):
    analysis = Analysis(
        verdict=Verdict.UNREACHABLE, explanation="Not called.",
        searches=[Search(text="_.template", matches=0), Search(text="lodash", matches=3)],
    )  # fmt: skip
    text = render(make_report(make_finding(analysis=analysis)), kind)

    assert "Likely not reachable" in text
    assert "_.template" in text
    assert "3" in text


@pytest.mark.parametrize("kind", FORMATS)
def test_changed_only_reports_say_what_changed_and_what_it_fixes(kind):
    report = make_report(
        base="main", resolved=[make_finding(advisory="GHSA-old")],
        changes=[Change(ecosystem="npm", name="lodash", before=["4.17.15"], after=["4.17.21"])],
    )  # fmt: skip
    text = render(report, kind)

    assert "main" in text
    assert "GHSA-old" in text
    assert "introduces no known vulnerabilities" in text


def test_hostile_text_cannot_run_in_html():
    text = render(make_report(make_finding(summary=HOSTILE)), "html")

    assert "<script>alert" not in text
    assert "&lt;script&gt;" in text


def test_links_must_be_web_addresses():
    finding = make_finding()
    finding.references = ["javascript:alert(1)"]

    assert "javascript:" not in render(make_report(finding), "html")


def test_hostile_text_cannot_break_out_of_markdown():
    text = render(make_report(make_finding(summary=HOSTILE)), "markdown")

    assert "<script>" not in text
    assert "\nnext" not in text


def test_hostile_text_cannot_control_the_terminal():
    text = render(make_report(make_finding(summary=HOSTILE)), "terminal")

    assert "\x07" not in text
    assert "\x1b[31m\x07" not in text
    assert "[red]x[/red]" in text, "shown as plain text, not used as styling"


def test_json_is_complete():
    data = json.loads(render(make_report(make_finding()), "json"))

    assert data["findings"][0]["id"] == "GHSA-1:lodash@4.17.15"
    assert data["actions"][0]["target_version"] == "4.17.21"


def test_html_needs_nothing_from_the_internet():
    text = render(make_report(make_finding()), "html")

    assert "<link" not in text
    assert " src=" not in text


@pytest.mark.parametrize("kind", FORMATS)
def test_a_deprecated_package_without_a_newer_version_is_worded_properly(kind):
    package = Package(name="old", version="1.3.3", ecosystem="npm", locations=["x"])
    item = Outdated(package=package, latest="1.3.3", change="patch", deprecated=True)
    text = render(make_report(outdated=[item]), kind)

    assert "→" not in text
    assert "1.3.3, deprecated with no newer version" in text


@pytest.mark.parametrize("kind", FORMATS)
def test_says_how_many_versions_are_estimates(kind):
    text = render(make_report(estimated_count=5), kind)

    assert "5 versions are estimates" in " ".join(text.split())


def test_the_short_terminal_report_says_what_it_leaves_out():
    many = [make_finding("big", f"GHSA-{i}") for i in range(10)]
    others = [make_finding(f"pkg{i}", "GHSA-x", Severity.LOW) for i in range(30)]
    text = " ".join(render_terminal(make_report(*many, *others), full=False).split())

    assert "40 known vulnerabilities in 31 packages" in text
    assert "and 7 more issues" in text
    for i in range(30):
        assert f"pkg{i}" in text, "every affected package is named, even in the short report"
    assert "--all" in text


def test_a_small_terminal_report_leaves_nothing_out():
    assert "--all" not in render_terminal(make_report(make_finding()), full=False)


def test_packages_left_out_of_the_short_report_are_listed_with_their_version():
    text = render_terminal(
        make_report(*(make_finding(f"p{i}", "GHSA-x", Severity.LOW) for i in range(20))), full=False
    )

    assert "p19 4.17.15" in " ".join(text.split())


@pytest.mark.parametrize("kind", FORMATS)
def test_says_when_the_proposed_version_has_problems_of_its_own(kind):
    finding = make_finding()
    check = TargetCheck(package=finding.package, target="4.17.21", remaining=["GHSA-9"])
    text = " ".join(render(make_report(finding, targets=[check]), kind).split())

    assert "4.17.21 itself has 1 known issue with no fix: GHSA-9" in text


def indirect(*parents):
    finding = make_finding()
    finding.package.direct = False
    finding.package.brought_in_by = list(parents)
    return make_report(finding)


@pytest.mark.parametrize("kind", FORMATS)
def test_an_indirect_package_shows_what_brings_it_in(kind):
    text = " ".join(render(indirect("grunt 1.0.3", "nyc 14.1.1"), kind).split())

    assert "Brought in by grunt 1.0.3, nyc 14.1.1" in text.replace("\\", "")


@pytest.mark.parametrize("kind", FORMATS)
def test_a_long_list_of_parents_is_counted(kind):
    text = " ".join(render(indirect(*(f"p{i} 1.0" for i in range(9))), kind).split())

    assert "p4 1.0 and 4 more" in text


@pytest.mark.parametrize("kind", FORMATS)
def test_says_when_the_parent_is_not_known(kind):
    assert "not known which package brings it in" in " ".join(render(indirect(), kind).split())


@pytest.mark.parametrize("kind", FORMATS)
def test_a_direct_package_has_no_parent_line(kind):
    text = render(make_report(make_finding()), kind).lower()

    assert "brought in by" not in text
    assert "brings it in" not in text


@pytest.mark.parametrize("kind", FORMATS)
def test_says_which_version_of_each_parent_to_update_to(kind):
    report = indirect("a 1.0.0", "b 1.0.0", "c 1.0.0", "d 1.0.0")
    report.parents = [
        ParentCheck(
            package=report.findings[0].package,
            updates=[
                ParentUpdate(name="a", version="1.0.0", state="update", target="2.0.0",
                             remaining=["GHSA-9"]),
                ParentUpdate(name="b", version="1.0.0", state="refresh"),
                ParentUpdate(name="c", version="1.0.0", state="none", newest="1.4.2"),
                ParentUpdate(name="d", version="1.0.0", state="unknown"),
            ],
        )
    ]  # fmt: skip
    text = " ".join(render(report, kind).replace("\\", "").split())

    assert "Update a 1.0.0 → 2.0.0 (major)" in text
    assert "a 2.0.0 itself has 1 known issue with no fix: GHSA-9" in text
    assert "Refresh the lockfile: b 1.0.0 already accepts a fixed version" in text
    assert "No version found that fixes it: c (newest 1.4.2)" in text
    assert "Could not work out which version to update to: d" in text
