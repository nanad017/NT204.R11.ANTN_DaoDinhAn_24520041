"""Normalize Core Engine detections and persist operator alerts in SQLite."""

import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
from pathlib import Path
from uuid import uuid4

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
PRIORITY_SEVERITY = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM"}


def utc_time(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be an ISO 8601 string")
    parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value.strip()


def _positive(value, field):
    if type(value) is not int or not 1 <= value <= 2**63 - 1:
        raise ValueError(f"{field} must be a positive integer in SQLite range")
    return value


@dataclass(frozen=True)
class Alert:
    alert_id: str
    first_seen: str
    last_seen: str
    count: int
    sid: int
    message: str
    severity: str
    src_ip: str
    dst_ip: str
    protocol: str
    application_protocol: str
    flow_id: int
    classtype: str

    @classmethod
    def from_detection(cls, event):
        def field(name):
            return getattr(event, name, None)

        timestamp = utc_time(field("timestamp"))
        protocol = _text(field("protocol"), "protocol").upper()
        if protocol not in {"TCP", "UDP"}:
            raise ValueError("protocol must be TCP or UDP")
        priority = field("priority")
        if priority is not None:
            _positive(priority, "priority")
        return cls(
            alert_id=uuid4().hex, first_seen=timestamp, last_seen=timestamp, count=1,
            sid=_positive(field("sid"), "sid"), message=_text(field("msg"), "msg"),
            severity=PRIORITY_SEVERITY.get(priority, "LOW"),
            src_ip=str(IPv4Address(_text(field("src_ip"), "src_ip"))),
            dst_ip=str(IPv4Address(_text(field("dest_ip"), "dest_ip"))),
            protocol=protocol, flow_id=_positive(field("flow_id"), "flow_id"),
            application_protocol=_text(field("application_protocol") or "unknown", "application_protocol").lower(),
            classtype=_text(field("classtype") or "unknown", "classtype"),
        )


class AlertRepository:
    def __init__(self, path, *, readonly=False):
        path = Path(path)
        if readonly:
            self.db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            self.db = sqlite3.connect(path)
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                    count INTEGER NOT NULL, sid INTEGER NOT NULL, message TEXT NOT NULL,
                    severity TEXT NOT NULL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL, application_protocol TEXT NOT NULL,
                    flow_id INTEGER NOT NULL, classtype TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS alerts_group ON alerts(sid, src_ip, dst_ip, first_seen);
                CREATE INDEX IF NOT EXISTS alerts_time ON alerts(first_seen);
            """)
        self.db.row_factory = sqlite3.Row

    def close(self):
        self.db.close()

    def save(self, alert, window):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if window is not None:
                seen = datetime.fromisoformat(alert.first_seen)
                earliest = seen - min(window, seen - datetime.min.replace(tzinfo=timezone.utc))
                latest = seen + min(window, datetime.max.replace(tzinfo=timezone.utc) - seen)
                row = self.db.execute("""
                    SELECT * FROM alerts WHERE sid=? AND src_ip=? AND dst_ip=?
                    AND first_seen >= ? AND last_seen <= ?
                    ORDER BY first_seen DESC, alert_id LIMIT 1
                """, (alert.sid, alert.src_ip, alert.dst_ip, earliest.isoformat(timespec="microseconds"),
                      latest.isoformat(timespec="microseconds"))).fetchone()
                # A capture may reopen this database with a shorter window.
                if row and (datetime.fromisoformat(row["last_seen"]) -
                            datetime.fromisoformat(row["first_seen"])) <= window:
                    return Alert(**self.db.execute("""
                        UPDATE alerts SET first_seen=min(first_seen,?), last_seen=max(last_seen,?),
                            count=count+1 WHERE alert_id=? RETURNING *
                    """, (alert.first_seen, alert.last_seen, row["alert_id"])).fetchone())
            fields = asdict(alert)
            self.db.execute(f"INSERT INTO alerts ({','.join(fields)}) VALUES ({','.join('?' for _ in fields)})",
                            tuple(fields.values()))
            return alert

    def query(self, *, start=None, end=None, severity=None, sid=None, src_ip=None, dst_ip=None):
        start = utc_time(start) if start is not None else None
        end = utc_time(end) if end is not None else None
        if start and end and start > end:
            raise ValueError("from must be before or equal to to")
        conditions, params = [], []
        for expr, value in (("first_seen >= ?", start), ("first_seen < ?", end), ("severity = ?", severity),
                            ("sid = ?", sid), ("src_ip = ?", src_ip), ("dst_ip = ?", dst_ip)):
            if value is not None:
                conditions.append(expr)
                params.append(value)
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        rows = self.db.execute("SELECT * FROM alerts" + where + " ORDER BY first_seen,alert_id", params)
        return (Alert(**row) for row in rows)


class AlertManager:
    def __init__(self, repository, *, min_severity="LOW", suppressed_sids=(), window_seconds=60):
        self.repository = repository
        self.minimum = SEVERITIES.index(min_severity)
        self.suppressed_sids = set(suppressed_sids)
        if window_seconds is not None and not 0 <= window_seconds <= 315537897599:
            raise ValueError("invalid aggregation window in seconds")
        self.window = None if window_seconds is None else timedelta(seconds=window_seconds)

    def process(self, event):
        """Return (saved alert, None) or (None, filtering/validation reason)."""
        try:
            alert = Alert.from_detection(event)
        except (ValueError, OverflowError) as exc:
            return None, f"invalid detection: {exc}"
        if alert.sid in self.suppressed_sids:
            return None, "suppressed SID"
        if SEVERITIES.index(alert.severity) < self.minimum:
            return None, "below minimum severity"
        return self.repository.save(alert, self.window), None
