import json
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest

from main import main as capture
from report import generate_report, main as report_cli
from src.alerts import AlertManager, AlertRepository
from src.core_engine.models import DetectionEvent


def event(**changes):
    base = DetectionEvent(timestamp="2026-11-01T07:00:00+07:00", sid=7, rev=1,
                          msg=" DNS activity ", src_ip="192.0.2.1", dest_ip="192.0.2.2",
                          protocol="udp", application_protocol="DNS", flow_id=4,
                          priority=2, classtype="dns-activity")
    return replace(base, **changes)


@pytest.fixture
def repo(tmp_path):
    with closing(AlertRepository(tmp_path / "alerts.sqlite")) as repository:
        yield repository


def test_TC01_valid_and_unique(repo):
    manager = AlertManager(repo, window_seconds=None)
    first, reason = manager.process(event())
    second, _ = manager.process(event())
    assert reason is None and first.alert_id != second.alert_id
    assert (first.first_seen, first.last_seen, first.count) == ("2026-11-01T00:00:00.000000+00:00",) * 2 + (1,)
    assert (first.sid, first.message, first.src_ip, first.dst_ip, first.protocol,
            first.application_protocol, first.flow_id) == (7, "DNS activity", "192.0.2.1", "192.0.2.2", "UDP", "dns", 4)


def test_TC02_priority(repo):
    manager = AlertManager(repo, window_seconds=None)
    for priority, severity in [(1, "CRITICAL"), (2, "HIGH"), (3, "MEDIUM"), (4, "LOW"), (None, "LOW")]:
        assert manager.process(event(priority=priority))[0].severity == severity


def test_TC03_invalid(repo):
    manager = AlertManager(repo)
    for invalid in (object(), event(timestamp="bad"), event(sid=True), event(msg=" "),
                    event(src_ip="bad"), event(protocol="???"), event(flow_id=None)):
        alert, reason = manager.process(invalid)
        assert alert is None and reason.startswith("invalid detection:")
    assert list(repo.query()) == []


def test_TC04_min_severity(repo):
    manager = AlertManager(repo, min_severity="HIGH")
    assert manager.process(event(priority=3)) == (None, "below minimum severity")
    assert manager.process(event(priority=2))[0].severity == "HIGH"
    assert len(list(repo.query())) == 1


def test_TC05_suppressed_sid(repo):
    manager = AlertManager(repo, suppressed_sids=[7])
    assert manager.process(event()) == (None, "suppressed SID")
    manager.process(event(sid=8))
    assert [a.sid for a in repo.query()] == [8]


def test_TC06_independent_groups(repo):
    manager = AlertManager(repo)
    for changes in ({}, {"sid": 8}, {"src_ip": "192.0.2.3"}, {"dest_ip": "192.0.2.4"}):
        manager.process(event(**changes))
    assert [a.count for a in repo.query()] == [1] * 4


def test_TC07_aggregate_inclusive_window(repo):
    manager = AlertManager(repo, window_seconds=60)
    for time in ("00:00:30", "00:00:00", "00:01:00"):
        manager.process(event(timestamp="2026-11-01T" + time + "Z"))
    group, = repo.query()
    assert (group.count, group.first_seen, group.last_seen) == (
        3, "2026-11-01T00:00:00.000000+00:00", "2026-11-01T00:01:00.000000+00:00")


def test_TC08_outside_window(repo):
    manager = AlertManager(repo, window_seconds=60)
    manager.process(event())
    manager.process(event(timestamp="2026-11-01T00:00:59Z"))
    manager.process(event(timestamp="2026-11-01T00:01:00.000001Z"))
    assert [a.count for a in repo.query()] == [2, 1]


def test_TC09_persistence(tmp_path):
    path = tmp_path / "alerts.sqlite"
    with closing(AlertRepository(path)) as repo:
        alert, _ = AlertManager(repo).process(event())
    with closing(AlertRepository(path, readonly=True)) as reopened:
        assert list(reopened.query()) == [alert]


@pytest.fixture
def populated(repo):
    manager = AlertManager(repo)
    for changes in ({}, {}, {"timestamp": "2026-11-01T01:00:00Z"},
                    {"sid": 8, "src_ip": "192.0.2.3", "dest_ip": "192.0.2.4", "protocol": "tcp",
                     "application_protocol": "HTTP", "classtype": "web", "priority": 1}):
        manager.process(event(**changes))
    return repo


def test_TC10_filtered_query(populated):
    rows = list(populated.query(start="2026-11-01T07:00:00+07:00", end="2026-11-01T01:00:00Z",
                                severity="HIGH", sid=7, src_ip="192.0.2.1", dst_ip="192.0.2.2"))
    assert len(rows) == 1 and rows[0].count == 2
    assert list(populated.query(sid=7, dst_ip="192.0.2.4")) == []


def test_TC11_report_counts(populated):
    report = generate_report(populated)
    assert (report["total_alerts"], report["total_count"]) == (3, 4)
    assert report["severity"] == {"LOW": 0, "MEDIUM": 0, "HIGH": 2, "CRITICAL": 1}
    empty = generate_report(populated, start="2027-01-01")
    assert empty["total_alerts"] == empty["total_count"] == 0 and empty["top"]["sid"] == []


def test_TC12_rankings(populated):
    report = generate_report(populated, top_n=1)
    for name, expected in (("sid", 7), ("src_ip", "192.0.2.1"), ("dst_ip", "192.0.2.2"),
                           ("classtype", "dns-activity")):
        assert report["top"][name] == [{name: expected, "alerts": 2}]


def test_TC13_protocol_time(populated):
    report = generate_report(populated)
    assert report["by_protocol"] == {"UDP": 2, "TCP": 1}
    assert report["by_application_protocol"] == {"dns": 2, "http": 1}
    assert report["alerts_per_hour"] == {"2026-11-01T00:00:00Z": 2, "2026-11-01T01:00:00Z": 1}


def test_TC14_capture_to_report(tmp_path, capsys):
    root = Path(__file__).resolve().parents[1]
    db, raw = tmp_path / "alerts.sqlite", tmp_path / "detections.jsonl"
    assert capture(["--pcap", str(root / "TEST/assignment1/http_get/input.pcap"),
                    "--rules", str(root / "rules/assignment3.rules"), "--alert-db", str(db),
                    "--output", str(tmp_path / "events.jsonl"), "--alert-output", str(raw)]) == 0
    capsys.readouterr()
    assert report_cli(["--alert-db", str(db), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["total_count"] == len(raw.read_text().splitlines()) > 0
    assert report_cli(["--alert-db", str(db)]) == 0
    output = capsys.readouterr().out
    assert "IDS SECURITY REPORT" in output
    assert f"Total alerts: {report['total_alerts']} | Total detections in groups: {report['total_count']}" in output
