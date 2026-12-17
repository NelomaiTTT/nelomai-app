"""Executed over SSH in the panel checkout, with events.py prepended.

The calling driver identifies the receipt, never an arbitrary user or date range.
Only reduced fields are returned. The application's own reader checks size, path,
retention and SHA-256. No report contents are written to the acceptance host.
"""

import datetime as dt
import hashlib
import json
import re


def read_reports(rows, load, device, user_id, request, decode, start, end, check_logcat):
    reports = []
    for row in rows:
        try:
            path = load(row.id)
            data = json.loads(path.read_bytes())
            meta = data["device"]
            if (
                data["report_id"] != row.id
                or meta["id"] != device
                or meta["app_version"] != row.app_version
                or meta["platform"] != request["platform"]
                or row.user_id != user_id
            ):
                raise ValueError("inconsistent diagnostic metadata")
            if not (
                data.get("application_log") or data.get("helper_log") or data.get("logcat_log")
            ):
                raise ValueError("empty diagnostic")
            findings = decode(
                data, request["platform"], request["begin"], request["end"], request["offset"]
            )
            trigger = data.get("trigger", "manual")
            during = start <= row.generated_at <= end and (
                row.app_version == request["version"] or trigger == "tunnel_interrupted"
            )
            # A Stop sealed before the interval can be queued during it.
            # Prove delivery by exact ID without counting it as a new Stop.
            id_hash = hashlib.sha256(row.id.lower().encode()).hexdigest()
            prior_stop = (request["platform"] == "windows" and trigger == "tunnel_stopped"
                          and row.app_version == request["version"] and row.generated_at < start
                          and id_hash in request.get("queued_stops", ()))
            if during or findings or prior_stop:
                reports.append(
                    {
                        "id": row.id[:8],
                        "id_hash": id_hash,
                        "prior_stop": prior_stop,
                        "sha256": row.sha256,
                        "trigger": trigger
                        if during and trigger in ("tunnel_interrupted", "tunnel_stopped", "manual")
                        else "other",
                        "events": findings,
                        # Old versions and manual reports may omit this attachment.
                        # Keep all decoded crashes even if the Stop evidence is partial.
                        "missing_stop_logcat": (
                            during and trigger == "tunnel_stopped" and request["platform"] == "android"
                            and not check_logcat(data, request["begin"], request["end"], request["offset"])
                        ),
                    }
                )
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            IndexError,
            OverflowError,
            RecursionError,
        ):
            # Preserve the gap without throwing away independent crash evidence.
            reports.append(
                {
                    "id": row.id[:8],
                    "sha256": row.sha256,
                    "trigger": "other",
                    "invalid": True,
                    "events": [],
                }
            )
    return reports


def select_reports(request, decode, check_logcat):
    from app.client_diagnostics import load_client_diagnostic_report
    from app.database import SessionLocal
    from app.models import AppDevice, User
    from app.models import AppDiagnosticReport as Report
    from sqlalchemy import or_, select, text

    receipt = request["receipt"]
    rid = receipt.get("report_id")
    digest = receipt.get("report_sha256")
    device = receipt.get("device_id")
    if rid and not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9-]{27})?", rid):
        raise ValueError("invalid receipt ID")
    if digest and not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("invalid digest")
    if not (rid or digest or device):
        raise ValueError("missing receipt")
    start = dt.datetime.fromtimestamp(request["begin"], dt.timezone.utc)
    end = dt.datetime.fromtimestamp(request["end"], dt.timezone.utc)
    with SessionLocal() as db:
        db.execute(text("SET TRANSACTION READ ONLY"))
        db.execute(text("SET LOCAL statement_timeout = '8s'"))
        db.execute(text("SET LOCAL lock_timeout = '1s'"))
        admin = db.scalar(select(User).where(User.login == request["admin"]))
        if admin is None or not admin.is_active:
            raise ValueError("operator unavailable")
        # A previous-session report can be timestamped at the last checkpoint,
        # before the process actually crashed. Search by delivery time too.
        window = select(Report).where(
            or_(Report.generated_at >= start, Report.created_at >= start),
        )
        candidate = window.where(Report.app_version == request["version"])
        if request.get("installation") != "upgrade":
            window = candidate
        anchor = None
        if rid or digest:
            query = candidate
            if rid:
                query = query.where(Report.id.startswith(rid))
            if digest:
                query = query.where(Report.sha256 == digest)
            anchor = db.scalars(query.limit(2)).one_or_none()
            if anchor:
                if device and anchor.device_id != device:
                    raise ValueError("receipt device mismatch")
                device = anchor.device_id
        if not device:
            return {"receipt": False, "reports": []}
        owner = db.get(AppDevice, device)
        if not owner or owner.platform.value != request["platform"]:
            raise ValueError("wrong platform")
        if receipt.get("owner") is not None and owner.user_id != receipt["owner"]:
            raise ValueError("wrong QA owner")
        # A later report may contain the first exit record for an earlier crash.
        # Limit the query to this device; filter each embedded event by its own time.
        rows = db.scalars(
            window.where(Report.device_id == device).order_by(Report.generated_at).limit(201)
        ).all()
        if len(rows) > 200:
            raise ValueError("split the run into shorter cases")
        reports = read_reports(
            rows,
            lambda key: load_client_diagnostic_report(db, admin, key)[1],
            device,
            owner.user_id,
            request,
            decode,
            start,
            end,
            check_logcat,
        )
        # A report produced after the case can expose a crash, never certify the case.
        if rid or digest:
            matched = anchor is not None and start <= anchor.generated_at <= end
        else:
            matched = bool(receipt.get("owner")) and any(
                row.app_version == request["version"] and start <= row.generated_at <= end
                for row in rows
            )
        return {"receipt": matched, "reports": reports}
