"""Query stored IDS alerts or print a security report."""

import argparse
import json
import sqlite3
from collections import Counter
from contextlib import closing
from dataclasses import asdict

from src.alerts import AlertRepository, SEVERITIES, utc_time


def generate_report(repository, *, top_n=5, **filters):
    if top_n < 1:
        raise ValueError("top-n must be positive")
    for key in ("start", "end"):
        if filters.get(key) is not None:
            filters[key] = utc_time(filters[key])
    severity = Counter(dict.fromkeys(SEVERITIES, 0))
    dimensions = {name: Counter() for name in
                  ("sid", "classtype", "src_ip", "dst_ip", "protocol", "application_protocol")}
    hours = Counter()
    total = occurrences = 0
    for alert in repository.query(**filters):
        total += 1
        occurrences += alert.count
        severity[alert.severity] += 1
        for name, counts in dimensions.items():
            counts[getattr(alert, name)] += 1
        hours[alert.first_seen[:13] + ":00:00Z"] += 1

    def ranked(name):
        ordered = sorted(dimensions[name].items(), key=lambda item: (-item[1], item[0]))
        return [{name: value, "alerts": count} for value, count in ordered[:top_n]]

    return {
        "from": filters.get("start"), "to": filters.get("end"), "total_alerts": total,
        "total_count": occurrences, "severity": dict(severity),
        "top_n": top_n, "top": {k: ranked(k) for k in ("sid", "classtype", "src_ip", "dst_ip")},
        "by_sid": {str(k): v for k, v in dimensions["sid"].items()},
        "by_classtype": dict(dimensions["classtype"]), "by_protocol": dict(dimensions["protocol"]),
        "by_application_protocol": dict(dimensions["application_protocol"]), "alerts_per_hour": dict(hours),
    }


def render_report(report):
    lines = ["IDS SECURITY REPORT", f"Period (UTC): {report['from'] or '*'} -> {report['to'] or '*'}",
             f"Total alerts: {report['total_alerts']} | Total detections in groups: {report['total_count']}"]
    for name in ("severity", "by_sid", "by_classtype", "by_protocol", "by_application_protocol", "alerts_per_hour"):
        pairs = ", ".join(f"{k}={v}" for k, v in report[name].items())
        lines.append(f"{name}: {pairs or '-'}")
    for name, entries in report["top"].items():
        pairs = ", ".join(f"{e[name]} ({e['alerts']})" for e in entries)
        lines.append(f"Top {name}: {pairs or '-'}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alert-db", required=True)
    parser.add_argument("--from", dest="start")
    parser.add_argument("--to", dest="end")
    parser.add_argument("--severity", choices=SEVERITIES)
    parser.add_argument("--sid", type=int)
    parser.add_argument("--src-ip")
    parser.add_argument("--dst-ip")
    parser.add_argument("--top-n", type=int, default=5)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--list", action="store_true", help="List matching alerts instead of summary")
    args = parser.parse_args(argv)
    filters = {k: getattr(args, k) for k in ("start", "end", "severity", "sid", "src_ip", "dst_ip")}
    try:
        with closing(AlertRepository(args.alert_db, readonly=True)) as repository:
            if args.list:
                rows = repository.query(**filters)
                if args.format == "json":
                    print(json.dumps([asdict(a) for a in rows], ensure_ascii=False))
                else:
                    for a in rows:
                        print(f"{a.first_seen} {a.alert_id} {a.severity} SID={a.sid} "
                              f"{a.src_ip} -> {a.dst_ip} x{a.count} {a.message}")
            else:
                report = generate_report(repository, top_n=args.top_n, **filters)
                print(json.dumps(report, ensure_ascii=False, indent=2) if args.format == "json"
                      else render_report(report))
    except (sqlite3.Error, ValueError, OverflowError) as exc:
        parser.exit(2, f"Report error: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
