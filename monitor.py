
from pathlib import Path
from collections import deque
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import time

# Monitor only the project's test folder
TEST_FOLDER = Path(__file__).parent / "test_files"

# Detection settings (initial prototype values)
TIME_WINDOW_SECONDS = 10
MEDIUM_UNIQUE_FILES = 10
HIGH_UNIQUE_FILES = 20
HIGH_CHANGE_EVENTS = 30

# Extensions sometimes associated with encrypted files.
# These are clues only, not proof of ransomware.
SUSPICIOUS_EXTENSIONS = {
    ".locked",
    ".encrypted",
    ".crypt",
    ".enc",
    ".lock"
}


class RansomwareDetectionHandler(FileSystemEventHandler):

    def __init__(self):
        self.events = deque()
        self.last_alert_level = "LOW"

    def on_any_event(self, event):
        if event.is_directory:
            return

        if event.event_type not in {
            "created", "modified", "deleted", "moved"
        }:
            return

        now = time.time()

        # Record the event and the affected file path.
        self.events.append({
            "time": now,
            "type": event.event_type,
            "path": event.src_path
        })

        # Keep events from the last 10 seconds only.
        while (
            self.events
            and now - self.events[0]["time"] > TIME_WINDOW_SECONDS
        ):
            self.events.popleft()

        # Count distinct file paths, not just raw events.
        unique_files = {
            item["path"] for item in self.events
        }

        # Count changes that may be relevant to ransomware behavior.
        change_events = sum(
            1 for item in self.events
            if item["type"] in {"modified", "deleted", "moved"}
        )

        # Check source and destination extensions for rename/move events.
        suspicious_extension_found = False

        paths_to_check = [event.src_path]

        if event.event_type == "moved":
            paths_to_check.append(event.dest_path)

        for file_path in paths_to_check:
            if Path(file_path).suffix.lower() in SUSPICIOUS_EXTENSIONS:
                suspicious_extension_found = True

        # Calculate a simple prototype risk score.
        risk_score = 0
        reasons = []

        if len(unique_files) >= MEDIUM_UNIQUE_FILES:
            risk_score += 30
            reasons.append(
                f"{len(unique_files)} distinct files affected recently"
            )

        if len(unique_files) >= HIGH_UNIQUE_FILES:
            risk_score += 30
            reasons.append("High number of distinct files affected")

        if change_events >= HIGH_CHANGE_EVENTS:
            risk_score += 20
            reasons.append(
                f"{change_events} modification, deletion, or move events"
            )

        if suspicious_extension_found:
            risk_score += 40
            reasons.append("A suspicious file extension was observed")

        risk_score = min(risk_score, 100)

        if risk_score >= 70:
            risk_level = "HIGH"
        elif risk_score >= 30:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        print(
            f"[{event.event_type.upper()}] {event.src_path}"
        )

        if event.event_type == "moved":
            print(f"  Destination: {event.dest_path}")

        print(
            f"  Unique files in window: {len(unique_files)}"
        )
        print(f"  Change events in window: {change_events}")
        print(f"  Risk score: {risk_score}/100 ({risk_level})")

        # Report only when the risk level changes, or when
        # suspicious extension activity is detected.
        if risk_level != self.last_alert_level:
            if risk_level == "HIGH":
                print("\n!!! HIGH RISK ALERT !!!")
                print("Possible ransomware-like behavior detected.")
            elif risk_level == "MEDIUM":
                print("\n[WARNING] Medium-risk file activity.")
            else:
                print("\n[INFO] File activity is currently low.")

            if reasons:
                print("Reasons:")
                for reason in reasons:
                    print(f" - {reason}")

            print("Response: Alert only; no files or processes changed.\n")

        elif suspicious_extension_found:
            print(
                "[WARNING] Suspicious extension observed. "
                "This alone does not confirm ransomware.\n"
            )

        self.last_alert_level = risk_level


def main():
    TEST_FOLDER.mkdir(exist_ok=True)

    handler = RansomwareDetectionHandler()
    observer = Observer()
    observer.schedule(handler, str(TEST_FOLDER), recursive=True)

    print("=== Behavior-Based Ransomware Detection System ===")
    print(f"Monitoring folder: {TEST_FOLDER}")
    print(f"Time window: {TIME_WINDOW_SECONDS} seconds")
    print(f"Medium unique-file threshold: {MEDIUM_UNIQUE_FILES}")
    print(f"High unique-file threshold: {HIGH_UNIQUE_FILES}")
    print(f"High change-event threshold: {HIGH_CHANGE_EVENTS}")
    print("Mode: Alert only; no files or processes will be changed.")
    print("Press Ctrl+C to stop.\n")

    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping monitor...")
    finally:
        observer.stop()
        observer.join()
        print("Monitor stopped.")


if __name__ == "__main__":
    main()
