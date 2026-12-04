import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from config import DATABASE_FILE, TEST_FOLDER


@contextmanager
def connect():
    db = sqlite3.connect(str(DATABASE_FILE), timeout=20)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout=20000")
    db.execute("PRAGMA foreign_keys=ON")

    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def current_timestamp():
    return datetime.now().isoformat(timespec="seconds")


def initialize_database():
    with connect() as db:
        db.execute("PRAGMA journal_mode=WAL")

        db.execute("""CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            score INTEGER NOT NULL,
            details TEXT,
            status TEXT NOT NULL DEFAULT 'Open',
            acknowledged_at TEXT,
            resolved_at TEXT
        )""")

        db.execute("""CREATE TABLE IF NOT EXISTS activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            file_path TEXT NOT NULL
        )""")

        db.execute("""CREATE TABLE IF NOT EXISTS demo_files (
            filename TEXT PRIMARY KEY,
            location TEXT NOT NULL DEFAULT 'test'
        )""")

        db.execute("""CREATE TABLE IF NOT EXISTS monitored_folders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            path TEXT NOT NULL UNIQUE,
            added_at TEXT NOT NULL
        )""")

        db.execute("""CREATE TABLE IF NOT EXISTS scan_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            folder_path TEXT NOT NULL,
            files_scanned INTEGER NOT NULL DEFAULT 0,
            findings_count INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            message TEXT
        )""")

        db.execute("""CREATE TABLE IF NOT EXISTS scan_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            file_path TEXT NOT NULL,
            finding_type TEXT NOT NULL,
            details TEXT NOT NULL,
            entropy REAL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(scan_id) REFERENCES scan_runs(id)
                ON DELETE CASCADE
        )""")

        db.execute("""CREATE TABLE IF NOT EXISTS decoy_files (
            path TEXT PRIMARY KEY,
            created_at TEXT NOT NULL
        )""")

        # Add columns when opening a database from an earlier version.
        columns = {
            row["name"]
            for row in db.execute("PRAGMA table_info(incidents)")
        }

        for name, definition in (
            ("status", "TEXT NOT NULL DEFAULT 'Open'"),
            ("acknowledged_at", "TEXT"),
            ("resolved_at", "TEXT"),
        ):
            if name not in columns:
                db.execute(
                    f"ALTER TABLE incidents ADD COLUMN {name} {definition}"
                )

        db.execute(
            "INSERT OR IGNORE INTO monitored_folders(path, added_at) "
            "VALUES (?, ?)",
            (str(TEST_FOLDER.resolve()), current_timestamp()),
        )


def add_activity(event_type, file_path):
    with connect() as db:
        db.execute(
            "INSERT INTO activity(timestamp,event_type,file_path) "
            "VALUES(?,?,?)",
            (current_timestamp(), str(event_type), str(file_path)),
        )


def add_incident(risk_level, score, details):
    if risk_level not in {"LOW", "MEDIUM", "HIGH"}:
        raise ValueError("Invalid risk level")

    score = max(0, min(100, int(score)))

    with connect() as db:
        cur = db.execute(
            "INSERT INTO incidents(timestamp,risk_level,score,details) "
            "VALUES(?,?,?,?)",
            (
                current_timestamp(),
                risk_level,
                score,
                details or "No details available",
            ),
        )
        return cur.lastrowid


def get_incidents(limit=100):
    limit = max(1, min(int(limit), 1000))

    with connect() as db:
        return [
            dict(row)
            for row in db.execute(
                "SELECT * FROM incidents ORDER BY id DESC LIMIT ?",
                (limit,),
            )
        ]


def get_activity(limit=50):
    limit = max(1, min(int(limit), 1000))

    with connect() as db:
        return [
            dict(row)
            for row in db.execute(
                "SELECT * FROM activity ORDER BY id DESC LIMIT ?",
                (limit,),
            )
        ]


def get_statistics():
    with connect() as db:
        row = db.execute("""SELECT COUNT(*) AS total,
            SUM(CASE WHEN status='Open' THEN 1 ELSE 0 END) AS open,
            SUM(CASE WHEN status='Acknowledged' THEN 1 ELSE 0 END)
                AS acknowledged,
            SUM(CASE WHEN status='Resolved' THEN 1 ELSE 0 END)
                AS resolved
            FROM incidents""").fetchone()

        return {
            key: int(row[key] or 0)
            for key in ("total", "open", "acknowledged", "resolved")
        }


def set_incident_status(incident_id, status):
    if status not in {"Acknowledged", "Resolved"}:
        return False

    with connect() as db:
        row = db.execute(
            "SELECT status FROM incidents WHERE id=?",
            (incident_id,),
        ).fetchone()

        if row is None:
            return False

        if status == "Acknowledged" and row["status"] != "Open":
            return False

        if status == "Resolved" and row["status"] not in {
            "Open", "Acknowledged"
        }:
            return False

        column = (
            "acknowledged_at"
            if status == "Acknowledged"
            else "resolved_at"
        )

        db.execute(
            f"UPDATE incidents SET status=?, {column}=? WHERE id=?",
            (status, current_timestamp(), incident_id),
        )
        return True


def register_demo(filename):
    if not filename or Path(filename).name != filename:
        return False

    if filename in {".", ".."} or "/" in filename or "\\" in filename:
        return False

    with connect() as db:
        db.execute(
            "INSERT OR REPLACE INTO demo_files(filename,location) "
            "VALUES(?,'test')",
            (filename,),
        )

    return True


def demo_files(location):
    with connect() as db:
        return [
            row["filename"]
            for row in db.execute(
                "SELECT filename FROM demo_files "
                "WHERE location=? ORDER BY filename",
                (location,),
            )
        ]


def set_demo_location(filename, location):
    if location not in {"test", "quarantine"}:
        return False

    with connect() as db:
        cur = db.execute(
            "UPDATE demo_files SET location=? WHERE filename=?",
            (location, filename),
        )
        return cur.rowcount == 1


def remove_demo(filename):
    with connect() as db:
        cur = db.execute(
            "DELETE FROM demo_files WHERE filename=?",
            (filename,),
        )
        return cur.rowcount == 1


def add_monitored_folder(path):
    canonical = str(Path(path).resolve())

    with connect() as db:
        db.execute(
            "INSERT OR IGNORE INTO monitored_folders(path,added_at) "
            "VALUES(?,?)",
            (canonical, current_timestamp()),
        )


def remove_monitored_folder(path):
    canonical = str(Path(path).resolve())

    with connect() as db:
        cur = db.execute(
            "DELETE FROM monitored_folders WHERE path=?",
            (canonical,),
        )
        return cur.rowcount == 1


def get_monitored_folders():
    with connect() as db:
        return [
            dict(row)
            for row in db.execute(
                "SELECT * FROM monitored_folders ORDER BY id"
            )
        ]


def create_scan(folder):
    with connect() as db:
        cur = db.execute(
            "INSERT INTO scan_runs(started_at,folder_path,status) "
            "VALUES(?,?,'Running')",
            (current_timestamp(), str(folder)),
        )
        return cur.lastrowid


def finish_scan(
    scan_id,
    scanned,
    findings,
    status="Completed",
    message="",
):
    with connect() as db:
        db.execute("""UPDATE scan_runs SET finished_at=?,
            files_scanned=?, findings_count=?, status=?, message=?
            WHERE id=?""",
            (
                current_timestamp(),
                int(scanned),
                int(findings),
                status,
                message,
                scan_id,
            ),
        )


def add_scan_finding(
    scan_id,
    path,
    finding_type,
    details,
    entropy=None,
):
    with connect() as db:
        db.execute("""INSERT INTO scan_findings
            (scan_id,file_path,finding_type,details,entropy,created_at)
            VALUES(?,?,?,?,?,?)""",
            (
                scan_id,
                str(path),
                finding_type,
                details,
                entropy,
                current_timestamp(),
            ),
        )


def get_scans(limit=20):
    limit = max(1, min(int(limit), 100))

    with connect() as db:
        return [
            dict(row)
            for row in db.execute(
                "SELECT * FROM scan_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            )
        ]


def get_scan_findings(scan_id=None, limit=100):
    limit = max(1, min(int(limit), 500))

    with connect() as db:
        if scan_id is None:
            rows = db.execute(
                "SELECT * FROM scan_findings ORDER BY id DESC LIMIT ?",
                (limit,),
            )
        else:
            rows = db.execute(
                "SELECT * FROM scan_findings "
                "WHERE scan_id=? ORDER BY id DESC LIMIT ?",
                (int(scan_id), limit),
            )

        return [dict(row) for row in rows]


def register_decoy(path):
    canonical = str(Path(path).resolve())

    with connect() as db:
        db.execute(
            "INSERT OR IGNORE INTO decoy_files(path,created_at) "
            "VALUES(?,?)",
            (canonical, current_timestamp()),
        )


def is_decoy(path):
    canonical = str(Path(path).resolve())

    with connect() as db:
        return db.execute(
            "SELECT 1 FROM decoy_files WHERE path=?",
            (canonical,),
        ).fetchone() is not None


def get_decoys():
    with connect() as db:
        return [
            row["path"]
            for row in db.execute("SELECT path FROM decoy_files")
        ]


def remove_decoy(path):
    canonical = str(Path(path).resolve())

    with connect() as db:
        cur = db.execute(
            "DELETE FROM decoy_files WHERE path=?",
            (canonical,),
        )
        return cur.rowcount == 1