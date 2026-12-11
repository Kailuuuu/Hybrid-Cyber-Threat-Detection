
import os
import time
import threading
from pathlib import Path
from queue import Queue, Empty
from datetime import datetime, timezone

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from src.malware.malware_detector import detect_malware_indicators
from src.detection.hybrid_detector import analyze_hybrid_threat


IGNORED_DIRECTORIES = {
    ".venv",
    ".git",
    "__pycache__",
    "project-recovery",
    "project-backup",
}

IGNORED_EXTENSIONS = {
    ".tmp",
    ".part",
    ".crdownload",
    ".pyc",
}


class AegisFileEventHandler(FileSystemEventHandler):

    def __init__(self, event_queue):
        self.event_queue = event_queue

    def _queue_event(self, event_type, file_path):
        if not file_path:
            return

        path = Path(file_path)

        if any(part in IGNORED_DIRECTORIES for part in path.parts):
            return

        if path.suffix.lower() in IGNORED_EXTENSIONS:
            return

        self.event_queue.put((event_type, str(path)))

    def on_created(self, event):
        if not event.is_directory:
            self._queue_event("CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._queue_event("MODIFIED", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._queue_event("MOVED", event.dest_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._queue_event("DELETED", event.src_path)


class FileMonitorService:

    def __init__(self, folder_path, network_provider, on_result):
        self.folder_path = os.path.abspath(folder_path)
        self.network_provider = network_provider
        self.on_result = on_result

        self.event_queue = Queue()
        self.observer = Observer()
        self.worker = None
        self.running = False

        self.last_scan = {}
        self.lock = threading.Lock()

    def start(self):
        if not os.path.isdir(self.folder_path):
            raise ValueError(
                f"Monitoring folder does not exist: {self.folder_path}"
            )

        if self.running:
            return

        handler = AegisFileEventHandler(self.event_queue)

        self.observer.schedule(
            handler,
            self.folder_path,
            recursive=True
        )

        self.observer.start()

        self.running = True

        self.worker = threading.Thread(
            target=self._process_events,
            daemon=True,
            name="AEGIS-File-Scanner"
        )

        self.worker.start()

        print("AEGIS file monitoring started:", self.folder_path)

    def stop(self):
        if not self.running:
            return

        self.running = False
        self.observer.stop()
        self.observer.join(timeout=5)

        if self.worker:
            self.worker.join(timeout=5)

        print("AEGIS file monitoring stopped.")

    def _emit(self, result):
        try:
            self.on_result(result)
        except Exception as error:
            print("File event callback error:", error)

    def _process_events(self):
        while self.running or not self.event_queue.empty():
            try:
                event_type, file_path = self.event_queue.get(timeout=1)
            except Empty:
                continue

            try:
                self._handle_event(event_type, file_path)
            except Exception as error:
                print("File monitoring error:", error)
            finally:
                self.event_queue.task_done()

    def _handle_event(self, event_type, file_path):
        now = time.time()

        with self.lock:
            previous = self.last_scan.get(file_path, 0)

            if now - previous < 2:
                return

            self.last_scan[file_path] = now

        if event_type == "DELETED":
            self._emit({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": event_type,
                "file_name": os.path.basename(file_path),
                "file_path": file_path,
                "malware_status": "NOT_SCANNED",
                "malware_score": None,
                "hybrid_status": "NOT_ANALYZED",
                "hybrid_score": None,
                "alerts": ["File deleted"]
            })
            return

        if not os.path.isfile(file_path):
            return

        if not self._wait_for_stable_file(file_path):
            return

        malware_result = detect_malware_indicators(file_path)

        connections = self.network_provider()
        from src.monitoring.network_monitor import analyze_network_activity

        network_result = analyze_network_activity(connections)

        hybrid_result = analyze_hybrid_threat(
            network_result,
            malware_result
        )

        result = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "file_name": os.path.basename(file_path),
            "file_path": file_path,
            "malware_status": malware_result.get("status", "UNKNOWN"),
            "malware_score": malware_result.get("risk_score", 0),
            "hybrid_status": hybrid_result.get("status", "UNKNOWN"),
            "hybrid_score": hybrid_result.get("hybrid_score", 0),
            "alerts": (
                malware_result.get("alerts", []) +
                hybrid_result.get("alerts", [])
            )
        }

        self._emit(result)

    def _wait_for_stable_file(self, file_path):
        previous_size = None
        stable_checks = 0

        for _ in range(6):
            if not os.path.isfile(file_path):
                return False

            try:
                current_size = os.path.getsize(file_path)
            except OSError:
                return False

            if current_size == previous_size:
                stable_checks += 1
            else:
                stable_checks = 0

            if stable_checks >= 2:
                return True

            previous_size = current_size
            time.sleep(0.5)

        return os.path.isfile(file_path)
