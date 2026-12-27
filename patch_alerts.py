import pathlib

path = pathlib.Path("main.py")
src = path.read_text()

old = '''def create_alert_if_new(
    db: Session, rule_id: str, ev: EventCreate, ts: datetime, latency_ms: float
) -> Optional[Alert]:
    """Create an alert unless an OPEN alert already exists for this IP + rule."""
    query = db.query(Alert).filter(Alert.rule_id == rule_id, Alert.status == "OPEN")
    if ev.source_ip:
        query = query.filter(Alert.source_ip == ev.source_ip)
    else:
        query = query.filter(Alert.source_ip.is_(None))
    if query.first() is not None:
        return None

    rule = RULES[rule_id]'''

new = '''REOPEN_AFTER_SECONDS = 30  # an OPEN alert older than this is stale; auto-resolve it so a fresh one can be raised


def create_alert_if_new(
    db: Session, rule_id: str, ev: EventCreate, ts: datetime, latency_ms: float
) -> Optional[Alert]:
    """Create an alert unless a recent OPEN alert already exists for this IP + rule."""
    query = db.query(Alert).filter(Alert.rule_id == rule_id, Alert.status == "OPEN")
    if ev.source_ip:
        query = query.filter(Alert.source_ip == ev.source_ip)
    else:
        query = query.filter(Alert.source_ip.is_(None))
    existing = query.first()
    if existing is not None:
        if (ts - existing.timestamp).total_seconds() < REOPEN_AFTER_SECONDS:
            return None
        existing.status = "RESOLVED"
        if existing.resolved_at is None:
            existing.resolved_at = ts
        note = "[auto-resolved: superseded by a new detection]"
        existing.analyst_notes = f"{existing.analyst_notes} {note}" if existing.analyst_notes else note

    rule = RULES[rule_id]'''

if old not in src:
    raise SystemExit("PATTERN NOT FOUND -- aborting, no changes made")

src = src.replace(old, new, 1)
path.write_text(src)
print("PATCHED OK")
