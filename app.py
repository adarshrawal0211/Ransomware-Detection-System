import csv
import io
import threading
import uuid
import webbrowser
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

from config import (
    BASE_DIR,
    TEST_FOLDER,
    QUARANTINE_FOLDER,
    DEMO_FILE_COUNT,
    MAX_SCAN_FILE_BYTES,
    MAX_SCAN_FILES,
    HIGH_ENTROPY_THRESHOLD,
    ENTROPY_EXCLUDED_EXTENSIONS,
    SUSPICIOUS_EXTENSIONS,
    RESTRICT_QUARANTINE_TO_DEMO_FILES,
)

from database import (
    initialize_database,
    get_statistics,
    get_incidents,
    get_activity,
    set_incident_status,
    register_demo,
    demo_files,
    set_demo_location,
    remove_demo,
    add_monitored_folder,
    remove_monitored_folder,
    get_monitored_folders,
    create_scan,
    finish_scan,
    add_scan_finding,
    get_scans,
    get_scan_findings,
    register_decoy,
    get_decoys,
    remove_decoy,
)

from detector import detector, shannon_entropy


app = Flask(__name__)
file_operation_lock = threading.RLock()

initialize_database()


def api_error(message, code=400):
    return jsonify(success=False, message=str(message)), code


def unsafe_project_location(folder):
    """Reject project folders, their parents and quarantine locations."""

    folder = Path(folder).resolve()

    test_root = TEST_FOLDER.resolve()
    quarantine_root = QUARANTINE_FOLDER.resolve()
    project_root = BASE_DIR.resolve()

    # The built-in test_files folder and its children are allowed.
    if folder == test_root or test_root in folder.parents:
        return False

    if (
        folder == project_root
        or project_root in folder.parents
        or folder in project_root.parents
    ):
        return True

    if (
        folder == quarantine_root
        or quarantine_root in folder.parents
        or folder in quarantine_root.parents
    ):
        return True

    return False


def safe_path(folder, filename):

    if (
        not filename
        or filename in {".", ".."}
        or Path(filename).name != filename
        or "/" in filename
        or "\\" in filename
    ):
        raise ValueError("Invalid filename.")

    base = Path(folder).resolve()
    base.mkdir(parents=True, exist_ok=True)

    target = base / filename

    if target.is_symlink():
        raise ValueError("The target is a symbolic link.")

    resolved = target.resolve()

    if resolved.parent != base or resolved.name != filename:
        raise ValueError("The path is outside the permitted folder.")

    return target


def move_demo_file(
    filename,
    source_folder,
    destination_folder,
    new_location,
):

    source = safe_path(source_folder, filename)
    destination = safe_path(destination_folder, filename)

    if not source.is_file() or source.is_symlink():
        raise FileNotFoundError(
            "Registered demonstration file is missing or unsafe."
        )

    if destination.exists():
        raise FileExistsError(
            "A file with this name already exists at the destination."
        )

    source.replace(destination)

    try:
        if not set_demo_location(filename, new_location):
            raise RuntimeError(
                "Could not update the demonstration-file database record."
            )

    except Exception:
        if destination.exists() and not source.exists():
            destination.replace(source)
        raise


@app.get("/")
def home():
    return render_template("index.html")


@app.get("/api/status")
def status():
    return jsonify(detector.status())


@app.get("/api/statistics")
def statistics():
    return jsonify(get_statistics())


@app.get("/api/incidents")
def incidents():
    return jsonify(get_incidents())


@app.get("/api/activity")
def activity():
    return jsonify(get_activity())


@app.get("/api/folders")
def folders():
    return jsonify(get_monitored_folders())


@app.post("/api/folders")
def add_folder():

    data = request.get_json(silent=True) or {}
    raw_path = str(data.get("path", "")).strip().strip('"')

    if not raw_path:
        return api_error("Enter a folder path.")

    try:
        folder = Path(raw_path).expanduser().resolve(strict=True)

        if not folder.is_dir():
            return api_error("The selected path is not a folder.")

        if folder == Path(folder.anchor):
            return api_error(
                "Do not monitor an entire drive or filesystem root."
            )

        if unsafe_project_location(folder):
            return api_error(
                "Do not add the project folder, its parent folders, "
                "or quarantine. Select a specific data folder."
            )

        add_monitored_folder(folder)

        if detector.running:
            detector.stop()
            detector.start()

        return jsonify(
            success=True,
            message="Folder added to monitoring list.",
            folders=get_monitored_folders(),
        )

    except FileNotFoundError:
        return api_error("That folder does not exist.")

    except PermissionError:
        return api_error(
            "The application does not have permission to access that folder."
        )

    except Exception as exc:
        return api_error(exc, 500)


@app.delete("/api/folders")
def delete_folder():

    data = request.get_json(silent=True) or {}
    raw_path = str(data.get("path", "")).strip()

    try:
        folder = Path(raw_path).resolve(strict=True)

        if folder == TEST_FOLDER.resolve():
            return api_error(
                "The built-in test_files folder cannot be removed."
            )

        was_running = detector.running

        if was_running:
            detector.stop()

        removed = remove_monitored_folder(folder)

        if was_running:
            detector.start()

        return jsonify(
            success=removed,
            message=(
                "Folder removed."
                if removed
                else "Folder was not in the monitoring list."
            ),
        )

    except FileNotFoundError:
        return api_error("The folder no longer exists.")

    except Exception as exc:
        return api_error(exc, 500)


@app.post("/api/monitor/start")
def start_monitoring():

    try:
        started = detector.start()

        return jsonify(
            success=True,
            message=(
                "Monitoring started."
                if started
                else "Monitoring is already running."
            ),
        )

    except Exception as exc:
        return api_error(
            f"Unable to start monitoring: {exc}",
            500,
        )


@app.post("/api/monitor/stop")
def stop_monitoring():

    detector.stop()

    return jsonify(
        success=True,
        message="Monitoring stopped.",
    )


@app.post("/api/scan")
def scan_folder():

    data = request.get_json(silent=True) or {}
    raw_path = str(data.get("path", "")).strip().strip('"')

    if not raw_path:
        return api_error("Enter a folder path to scan.")

    try:
        folder = Path(raw_path).expanduser().resolve(strict=True)

        if not folder.is_dir():
            return api_error("Choose an existing folder.")

        if folder == Path(folder.anchor) or unsafe_project_location(folder):
            return api_error(
                "Do not scan a drive root, the application folder, "
                "its parent folders, or quarantine."
            )

        scan_id = create_scan(folder)

        scanned = 0
        findings = 0

        try:
            for file_path in folder.rglob("*"):

                if scanned >= MAX_SCAN_FILES:
                    break

                try:
                    if file_path.is_symlink() or not file_path.is_file():
                        continue

                    if file_path.stat().st_size > MAX_SCAN_FILE_BYTES:
                        continue

                    scanned += 1
                    extension = file_path.suffix.lower()

                    if extension in SUSPICIOUS_EXTENSIONS:

                        add_scan_finding(
                            scan_id,
                            file_path,
                            "Suspicious extension",
                            f"The filename ends with the suspicious "
                            f"extension {extension}.",
                        )

                        findings += 1

                    if extension not in ENTROPY_EXCLUDED_EXTENSIONS:

                        entropy = shannon_entropy(file_path)

                        if (
                            entropy is not None
                            and entropy >= HIGH_ENTROPY_THRESHOLD
                        ):

                            add_scan_finding(
                                scan_id,
                                file_path,
                                "High entropy",
                                "The sampled content has unusually high "
                                "byte entropy. This is an indicator, "
                                "not proof of ransomware.",
                                round(entropy, 3),
                            )

                            findings += 1

                except OSError:
                    continue

            message = (
                "File-count limit reached."
                if scanned >= MAX_SCAN_FILES
                else ""
            )

            finish_scan(
                scan_id,
                scanned,
                findings,
                "Completed",
                message,
            )

        except Exception as exc:

            finish_scan(
                scan_id,
                scanned,
                findings,
                "Failed",
                str(exc),
            )

            raise

        return jsonify(
            success=True,
            scan_id=scan_id,
            scanned=scanned,
            findings=findings,
            message=(
                f"Scan completed: {scanned} files checked "
                f"and {findings} findings recorded."
            ),
        )

    except FileNotFoundError:
        return api_error("The selected folder does not exist.")

    except PermissionError:
        return api_error("Permission denied while scanning this folder.")

    except Exception as exc:
        return api_error(f"Scan failed: {exc}", 500)


@app.get("/api/scans")
def scan_history():

    return jsonify(
        runs=get_scans(),
        findings=get_scan_findings(),
    )


@app.post("/api/decoy/create")
def create_decoy():

    path = TEST_FOLDER / f"RDS_DECOY_{uuid.uuid4().hex[:10]}.txt"

    try:
        # Register before writing so the watcher can identify
        # the file from its first file-system event.
        register_decoy(path)

        path.write_text(
            "Harmless ransomware-detection decoy file. Do not edit.\n",
            encoding="utf-8",
        )

        return jsonify(
            success=True,
            message="A harmless decoy file was created in test_files.",
            path=str(path),
        )

    except Exception as exc:

        remove_decoy(path)

        try:
            if path.exists() and path.is_file():
                path.unlink()
        except OSError:
            pass

        return api_error(
            f"Could not create decoy file: {exc}",
            500,
        )


@app.post("/api/demo")
def generate_demo_files():

    if not detector.running:
        return api_error(
            "Start monitoring before generating demonstration files."
        )

    created = []

    with file_operation_lock:

        try:
            for number in range(1, DEMO_FILE_COUNT + 1):

                filename = (
                    f"rds_demo_{uuid.uuid4().hex}_{number:02d}.txt"
                )

                path = safe_path(TEST_FOLDER, filename)

                path.write_text(
                    f"Harmless demonstration file {number}.\n",
                    encoding="utf-8",
                )

                if not register_demo(filename):
                    path.unlink(missing_ok=True)

                    raise RuntimeError(
                        f"Could not register {filename} in the database."
                    )

                created.append(filename)

            return jsonify(
                success=True,
                message=(
                    f"Created and registered {len(created)} "
                    "harmless demo files."
                ),
                count=len(created),
            )

        except Exception as exc:

            for filename in created:
                try:
                    safe_path(TEST_FOLDER, filename).unlink(
                        missing_ok=True
                    )
                    remove_demo(filename)

                except OSError as cleanup_error:
                    print("Demo rollback error:", cleanup_error)

            return api_error(
                f"Demo generation failed: {exc}",
                500,
            )


@app.post("/api/quarantine")
def quarantine_demo_files():

    moved = 0
    failed = 0

    if not RESTRICT_QUARANTINE_TO_DEMO_FILES:
        return api_error(
            "Quarantine is disabled by the current safety configuration.",
            403,
        )

    with file_operation_lock:

        for filename in demo_files("test"):

            try:
                move_demo_file(
                    filename,
                    TEST_FOLDER,
                    QUARANTINE_FOLDER,
                    "quarantine",
                )
                moved += 1

            except Exception as exc:
                failed += 1
                print("Quarantine error:", exc)

    return jsonify(
        success=(failed == 0),
        message=(
            f"Quarantined {moved} registered demo files; "
            f"{failed} failed."
        ),
        moved=moved,
        failed=failed,
    )


@app.post("/api/restore")
def restore_demo_files():

    restored = 0
    failed = 0

    with file_operation_lock:

        for filename in demo_files("quarantine"):

            try:
                move_demo_file(
                    filename,
                    QUARANTINE_FOLDER,
                    TEST_FOLDER,
                    "test",
                )
                restored += 1

            except Exception as exc:
                failed += 1
                print("Restore error:", exc)

    return jsonify(
        success=(failed == 0),
        message=(
            f"Restored {restored} registered demo files; "
            f"{failed} failed."
        ),
        restored=restored,
        failed=failed,
    )


@app.post("/api/cleanup")
def cleanup_demo_files():

    deleted = 0
    failed = 0

    with file_operation_lock:

        # Delete only registered demo files.
        for location, folder in (
            ("test", TEST_FOLDER),
            ("quarantine", QUARANTINE_FOLDER),
        ):

            for filename in demo_files(location):

                try:
                    path = safe_path(folder, filename)

                    if path.exists():

                        if not path.is_file() or path.is_symlink():
                            raise ValueError(
                                "Registered path is not a safe regular file."
                            )

                        path.unlink()
                        deleted += 1

                    remove_demo(filename)

                except Exception as exc:
                    failed += 1
                    print("Demo cleanup error:", exc)

        # Remove only decoys located directly inside test_files.
        for stored_path in get_decoys():

            try:
                decoy_path = Path(stored_path)

                if decoy_path.parent.resolve() != TEST_FOLDER.resolve():
                    raise ValueError(
                        "Decoy path is outside the permitted test folder."
                    )

                if decoy_path.is_symlink():
                    raise ValueError("Decoy path is a symbolic link.")

                if decoy_path.exists():

                    if not decoy_path.is_file():
                        raise ValueError(
                            "Decoy path is not a regular file."
                        )

                    decoy_path.unlink()
                    deleted += 1

                remove_decoy(decoy_path)

            except Exception as exc:
                failed += 1
                print("Decoy cleanup error:", exc)

    return jsonify(
        success=(failed == 0),
        message=(
            f"Deleted {deleted} registered demo/decoy files; "
            f"{failed} failed."
        ),
        deleted=deleted,
        failed=failed,
    )


@app.post("/api/incidents/<int:incident_id>/status")
def update_incident_status(incident_id):

    data = request.get_json(silent=True) or {}
    new_status = data.get("status")

    if new_status not in {"Acknowledged", "Resolved"}:
        return api_error("Invalid incident status.")

    changed = set_incident_status(
        incident_id,
        new_status,
    )

    return jsonify(
        success=changed,
        message=(
            "Incident status updated."
            if changed
            else "No status change was made."
        ),
    )


@app.get("/api/export")
def export_incidents():

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "ID",
        "Timestamp",
        "Risk",
        "Score",
        "Details",
        "Status",
        "Acknowledged At",
        "Resolved At",
    ])

    for row in get_incidents(1000):

        writer.writerow([
            row.get("id"),
            row.get("timestamp"),
            row.get("risk_level"),
            row.get("score"),
            row.get("details"),
            row.get("status"),
            row.get("acknowledged_at"),
            row.get("resolved_at"),
        ])

    return Response(
        "\ufeff" + output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
                "attachment; filename=ransomware_incidents.csv"
        },
    )


if __name__ == "__main__":

    dashboard_url = "http://127.0.0.1:5000"

    threading.Timer(
        1.2,
        lambda: webbrowser.open_new_tab(dashboard_url),
    ).start()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        use_reloader=False,
        threaded=True,
    )