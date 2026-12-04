import math
import threading
import time
from collections import Counter, deque
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from config import (
    MONITOR_WINDOW_SECONDS,
    EVENT_DEDUP_SECONDS,
    INCIDENT_COOLDOWN_SECONDS,
    SUSPICIOUS_EXTENSIONS,
    MEDIUM_UNIQUE_FILE_THRESHOLD,
    HIGH_UNIQUE_FILE_THRESHOLD,
    MEDIUM_EVENT_THRESHOLD,
    HIGH_EVENT_THRESHOLD,
    SUSPICIOUS_DELETE_THRESHOLD,
    HIGH_DELETE_THRESHOLD,
    SUSPICIOUS_EXTENSION_THRESHOLD,
    MEDIUM_RISK_THRESHOLD,
    HIGH_RISK_THRESHOLD,
    MAX_RISK_SCORE,
    UNIQUE_FILE_RISK_SCORE,
    HIGH_UNIQUE_FILE_RISK_SCORE,
    FILE_ACTIVITY_RISK_SCORE,
    HIGH_EVENT_RISK_SCORE,
    DELETE_RENAME_RISK_SCORE,
    HIGH_DELETE_RISK_SCORE,
    SUSPICIOUS_EXTENSION_RISK_SCORE,
    ENTROPY_RISK_SCORE,
    DECOY_RISK_SCORE,
    ENTROPY_SAMPLE_BYTES,
    MAX_SCAN_FILE_BYTES,
    HIGH_ENTROPY_THRESHOLD,
    ENTROPY_EXCLUDED_EXTENSIONS,
)

from database import (
    add_activity,
    add_incident,
    get_monitored_folders,
    is_decoy,
)


def shannon_entropy(path, sample_bytes=ENTROPY_SAMPLE_BYTES):
    """Calculate Shannon entropy for a bounded sample: 0–8 bits per byte."""

    file_path = Path(path)

    try:
        if file_path.is_symlink() or not file_path.is_file():
            return None

        if file_path.stat().st_size > MAX_SCAN_FILE_BYTES:
            return None

        with file_path.open("rb") as handle:
            sample = handle.read(sample_bytes)

        if not sample:
            return 0.0

        counts = Counter(sample)
        size = len(sample)

        return -sum(
            (count / size) * math.log2(count / size)
            for count in counts.values()
        )

    except OSError:
        return None


class FileHandler(FileSystemEventHandler):

    def __init__(self, detector):
        self.detector = detector

    def on_created(self, event):
        if not event.is_directory:
            self.detector.process("CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.detector.process("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.detector.process("DELETED", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.detector.process(
                "MOVED",
                event.dest_path,
                event.src_path,
            )


class Detector:

    def __init__(self):
        self.lock = threading.RLock()
        self.lifecycle_lock = threading.Lock()

        self.observers = []
        self.running = False

        # Each event stores:
        # time, event type, current path, source path,
        # decoy indicator and high-entropy indicator.
        self.events = deque()
        self.recent_events = {}

        self.last_incident = 0.0
        self.incident_pending = False

        self.score = 0
        self.risk = "LOW"
        self.reasons = []

        self.last_activity = "No activity detected"
        self.monitored_paths = []

    def _reset(self):
        self.events.clear()
        self.recent_events.clear()

        self.last_incident = 0.0
        self.incident_pending = False

        self.score = 0
        self.risk = "LOW"
        self.reasons = []

    def start(self):

        with self.lifecycle_lock:

            with self.lock:

                if self.running:
                    return False

                folders = [
                    Path(row["path"]).resolve()
                    for row in get_monitored_folders()
                ]

                folders = [
                    folder for folder in folders
                    if folder.is_dir()
                ]

                if not folders:
                    raise ValueError(
                        "Add at least one existing folder before starting monitoring."
                    )

                # A parent folder already covers its nested folders.
                unique_folders = []

                for folder in sorted(
                    folders,
                    key=lambda item: len(str(item)),
                ):
                    if not any(
                        folder == parent or parent in folder.parents
                        for parent in unique_folders
                    ):
                        unique_folders.append(folder)

                self._reset()

                self.last_activity = "Monitoring started"

                self.monitored_paths = [
                    str(folder) for folder in unique_folders
                ]

                # Set running before observers start so their first
                # file-system events are not discarded.
                self.running = True

            started = []

            try:
                for folder in unique_folders:

                    observer = Observer()

                    observer.schedule(
                        FileHandler(self),
                        str(folder),
                        recursive=True,
                    )

                    observer.start()
                    started.append(observer)

            except Exception:

                for observer in started:
                    observer.stop()

                for observer in started:
                    observer.join(timeout=5)

                with self.lock:
                    self.running = False
                    self.monitored_paths = []

                raise

            with self.lock:
                self.observers = started

            return True

    def stop(self):

        with self.lifecycle_lock:

            with self.lock:

                if not self.running:
                    return False

                self.running = False
                observers = list(self.observers)

            for observer in observers:
                observer.stop()

            for observer in observers:
                observer.join(timeout=5)

            with self.lock:
                self.observers = []
                self.monitored_paths = []

                self._reset()

                self.last_activity = "Monitoring stopped"

            return True

    def process(self, event_type, path, source_path=None):

        if not path:
            return

        now = time.monotonic()

        current_path = str(path)
        source = str(source_path) if source_path else None

        event_key = (event_type, current_path, source)

        with self.lock:

            if not self.running:
                return

            # Remove old duplicate-event records.
            self.recent_events = {
                key: timestamp
                for key, timestamp in self.recent_events.items()
                if now - timestamp <= EVENT_DEDUP_SECONDS
            }

            if event_key in self.recent_events:
                return

            self.recent_events[event_key] = now

        try:
            add_activity(event_type, current_path)

        except Exception as exc:
            print("Activity logging error:", exc)

        # Check whether the event involves a registered decoy.
        decoy_hit = False

        for candidate in (current_path, source):

            if candidate:
                try:
                    if is_decoy(candidate):
                        decoy_hit = True
                        break

                except Exception as exc:
                    print("Decoy lookup error:", exc)

        # Check entropy for created or modified files.
        entropy_hit = False

        if (
            event_type in {"CREATED", "MODIFIED"}
            and Path(current_path).suffix.lower()
            not in ENTROPY_EXCLUDED_EXTENSIONS
        ):

            value = shannon_entropy(current_path)

            entropy_hit = (
                value is not None
                and value >= HIGH_ENTROPY_THRESHOLD
            )

        with self.lock:

            if not self.running:
                return

            self.events.append((
                now,
                event_type,
                current_path,
                source,
                decoy_hit,
                entropy_hit,
            ))

            self._expire(now)

            self.last_activity = (
                f"{event_type}: {Path(current_path).name}"
            )

        self.analyse(now)

    def _expire(self, now):

        while (
            self.events
            and now - self.events[0][0] > MONITOR_WINDOW_SECONDS
        ):
            self.events.popleft()

    def analyse(self, now=None):

        now = time.monotonic() if now is None else now

        should_log = False
        details = ""

        with self.lock:

            self._expire(now)

            events = list(self.events)

            affected = set()
            all_paths = set()

            delete_or_rename_count = 0
            decoy_detected = False
            entropy_detected = False

            for (
                _,
                event_type,
                current_path,
                source,
                decoy_hit,
                entropy_hit,
            ) in events:

                all_paths.add(current_path)

                if source:
                    all_paths.add(source)

                # A rename is treated as one affected file.
                affected.add(
                    source
                    if event_type == "MOVED" and source
                    else current_path
                )

                if event_type in {"DELETED", "MOVED"}:
                    delete_or_rename_count += 1

                decoy_detected = decoy_detected or decoy_hit
                entropy_detected = entropy_detected or entropy_hit

            suspicious_extension_count = sum(
                1
                for item in all_paths
                if Path(item).suffix.lower() in SUSPICIOUS_EXTENSIONS
            )

            unique_count = len(affected)
            event_count = len(events)

            score = 0
            reasons = []

            if unique_count >= MEDIUM_UNIQUE_FILE_THRESHOLD:
                score += UNIQUE_FILE_RISK_SCORE
                reasons.append(
                    f"{unique_count} different files affected "
                    "in the monitoring window"
                )

            if unique_count >= HIGH_UNIQUE_FILE_THRESHOLD:
                score += HIGH_UNIQUE_FILE_RISK_SCORE
                reasons.append(
                    "The number of affected files reached "
                    "the high threshold"
                )

            if event_count >= MEDIUM_EVENT_THRESHOLD:
                score += FILE_ACTIVITY_RISK_SCORE
                reasons.append(
                    f"High file-system activity ({event_count} events)"
                )

            if event_count >= HIGH_EVENT_THRESHOLD:
                score += HIGH_EVENT_RISK_SCORE
                reasons.append(
                    "The file-system event count reached "
                    "the high threshold"
                )

            if delete_or_rename_count >= SUSPICIOUS_DELETE_THRESHOLD:
                score += DELETE_RENAME_RISK_SCORE
                reasons.append(
                    "Repeated deletion or rename activity "
                    f"({delete_or_rename_count} operations)"
                )

            if delete_or_rename_count >= HIGH_DELETE_THRESHOLD:
                score += HIGH_DELETE_RISK_SCORE
                reasons.append(
                    "Deletion or rename activity reached "
                    "the high threshold"
                )

            if (
                suspicious_extension_count
                >= SUSPICIOUS_EXTENSION_THRESHOLD
            ):
                score += SUSPICIOUS_EXTENSION_RISK_SCORE
                reasons.append(
                    "A ransomware-associated file extension was observed"
                )

            if entropy_detected:
                score += ENTROPY_RISK_SCORE
                reasons.append(
                    "A file sample had unusually high byte entropy"
                )

            if decoy_detected:
                score += DECOY_RISK_SCORE
                reasons.append(
                    "A registered decoy file was modified, "
                    "renamed or deleted"
                )

            score = min(MAX_RISK_SCORE, score)

            if score >= HIGH_RISK_THRESHOLD:
                risk = "HIGH"
            elif score >= MEDIUM_RISK_THRESHOLD:
                risk = "MEDIUM"
            else:
                risk = "LOW"

            self.score = score
            self.risk = risk
            self.reasons = reasons

            if (
                risk == "HIGH"
                and not self.incident_pending
                and now - self.last_incident
                >= INCIDENT_COOLDOWN_SECONDS
            ):
                self.incident_pending = True
                should_log = True
                details = "; ".join(reasons)

        if should_log:

            try:
                add_incident("HIGH", score, details)

                with self.lock:
                    self.last_incident = now

            except Exception as exc:
                print("Incident logging error:", exc)

            finally:
                with self.lock:
                    self.incident_pending = False

        return score, risk, reasons

    def status(self):

        self.analyse()

        with self.lock:

            return {
                "running": self.running,
                "score": self.score,
                "risk": self.risk,
                "reasons": list(self.reasons),
                "last_activity": self.last_activity,
                "monitor_folders": list(self.monitored_paths),
                "monitor_folder": (
                    ", ".join(self.monitored_paths) or "None"
                ),
            }


detector = Detector()