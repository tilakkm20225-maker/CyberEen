import csv
import json
import os
import re
import subprocess
from functools import lru_cache
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv(override=True)


API_URL = os.getenv(
    "CYBEREEN_API_URL",
    "http://127.0.0.1:8000/api/events"
).rstrip("/")

API_KEY = os.getenv("CYBEREEN_API_KEY", "").strip()

POLL_INTERVAL = 10
REQUEST_TIMEOUT = 10
POWERSHELL_TIMEOUT = 30
MAX_EVENTS_PER_POLL = 100
STATE_FILE = Path(__file__).with_name("windows_collector_state.json")

CHANNELS = {
    "Security": [
        4624, 4625, 4634, 4648, 4672,
        4688, 4698, 4720, 4722, 4726,
        4728, 4732, 4756, 4798,
    ],
    "Microsoft-Windows-PowerShell/Operational": [4104],
    "System": [7045],
}

EVENT_NAMESPACE = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def load_state():
    """Load the last successfully processed Windows record ID per channel."""
    if not STATE_FILE.exists():
        return {}

    try:
        with STATE_FILE.open("r", encoding="utf-8") as file:
            state = json.load(file)

        if not isinstance(state, dict):
            raise ValueError("Collector state must be a JSON object.")

        return state
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"[STATE WARNING] Could not read collector state: {error}")
        return {}


def save_state(state):
    """Atomically save checkpoints, using a process-specific temporary file."""
    temporary = STATE_FILE.with_name(
        f"{STATE_FILE.stem}.{os.getpid()}.tmp"
    )

    for attempt in range(1, 6):
        try:
            with temporary.open("w", encoding="utf-8") as file:
                json.dump(state, file, indent=4)
                file.flush()
                os.fsync(file.fileno())

            os.replace(temporary, STATE_FILE)
            return True

        except PermissionError as error:
            print(f"[STATE WARNING] Attempt {attempt}/5: {error}")
            if attempt < 5:
                time.sleep(attempt * 0.3)

        except OSError as error:
            print(f"[STATE ERROR] Could not save checkpoint: {error}")
            break

        finally:
            try:
                if temporary.exists():
                    temporary.unlink()
            except OSError:
                pass

    print("[WARNING] Checkpoint was not saved. A restart may reprocess recent events.")
    return False


def get_events(channel, event_ids, after_record_id=None):
    """Fetch Windows events incrementally using event record IDs."""
    ids_filter = " or ".join(
        f"EventID={int(event_id)}"
        for event_id in event_ids
    )

    safe_channel = channel.replace("'", "''")

    if after_record_id is None:
        xpath = f"*[System[({ids_filter})]]"
        ordering = ""
    else:
        xpath = (
            f"*[System[({ids_filter}) "
            f"and (EventRecordID > {int(after_record_id)})]]"
        )
        ordering = "-Oldest"

    command = (
        f"Get-WinEvent -LogName '{safe_channel}' "
        f"-FilterXPath '{xpath}' "
        f"-MaxEvents {MAX_EVENTS_PER_POLL} {ordering} "
        "-ErrorAction Stop "
        "| ForEach-Object { $_.ToXml() }"
    )

    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            timeout=POWERSHELL_TIMEOUT,
            check=False,
        )

        if result.returncode != 0:
            error_text = (result.stderr or "").strip()

            if "No events were found" not in error_text:
                print(f"[LOG ERROR] {channel}: {error_text}")

            return []

        documents = result.stdout.split("</Event>")

        return [
            document + "</Event>"
            for document in documents
            if "<Event " in document
        ]

    except subprocess.TimeoutExpired:
        print(f"[TIMEOUT] Reading Windows channel: {channel}")
        return []

    except OSError as error:
        print(f"[POWERSHELL ERROR] Could not query {channel}: {error}")
        return []

    return None

def is_collector_polling_script(script):
    """Identify collector polling commands and known shell-integration fragments."""
    normalized = " ".join(script.lower().split())

    # Complete collector polling command
    required_indicators = (
        "get-winevent",
        "-logname",
        "-filterxpath",
        "-maxevents",
        "foreach-object",
        "toxml",
    )

    if all(indicator in normalized for indicator in required_indicators):
        return True

    # Exact routine fragments observed in this collector's PowerShell session.
    routine_fragments = {
        "prompt",
        "$global:?",
        "$_.toxml()",
        "{ $_.toxml() }",
        "{ set-strictmode -version 1; $_.origininfo }",
        "{ set-strictmode -version 1; $_.errorcategory_message }",
        "{ set-strictmode -version 1; $this.exception.innerexception.psmessagedetails }",
        "{ set-strictmode -version 1; $_.psmessagedetails }",
    }

    if normalized in routine_fragments:
        return True

    # Collector launch command recorded by PowerShell logging.
    if (
        "windows_collector.py" in normalized
        and "venv\\scripts\\python.exe" in normalized
    ):
        return True

    return False

@lru_cache(maxsize=128)
def resolve_windows_username(sid):
    """Resolve a Windows SID to DOMAIN\\username; cache repeated lookups."""
    if not sid or not re.fullmatch(r"S-\d-\d+(?:-\d+)+", sid):
        return "unknown"

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                (
                    "$sid = New-Object System.Security.Principal.SecurityIdentifier("
                    "'{0}'); "
                    "$sid.Translate([System.Security.Principal.NTAccount]).Value"
                ).format(sid),
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        return result.stdout.strip() or "unknown"
    except (subprocess.SubprocessError, OSError):
        return "unknown"

    
_SERVICE_CACHE = {}
_SERVICE_CACHE_TTL = 30


def get_services_for_pid(pid):
    """Return service names hosted by a Windows PID, with a short cache."""
    if not pid:
        return []

    try:
        normalized_pid = int(str(pid).strip(), 0)
    except (TypeError, ValueError):
        return []

    if normalized_pid <= 0:
        return []

    now = time.monotonic()
    cached = _SERVICE_CACHE.get(normalized_pid)
    if cached and now - cached[0] < _SERVICE_CACHE_TTL:
        return list(cached[1])

    services = []
    try:
        result = subprocess.run(
            [
                "tasklist", "/svc", "/fi", f"PID eq {normalized_pid}",
                "/fo", "csv", "/nh",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )

        if result.returncode == 0 and result.stdout.strip():
            rows = csv.reader(result.stdout.splitlines())
            for row in rows:
                if len(row) < 3:
                    continue
                try:
                    reported_pid = int(row[1].strip())
                except ValueError:
                    continue
                if reported_pid == normalized_pid:
                    service_field = row[2].strip()
                    if service_field and service_field.lower() != "n/a":
                        services = [
                            name.strip()
                            for name in service_field.split(",")
                            if name.strip()
                        ]
                    break
    except (OSError, subprocess.SubprocessError):
        # Attribution is enrichment only; never discard the original event.
        return []

    _SERVICE_CACHE[normalized_pid] = (now, services)
    return list(services)


def parse_event(xml_data, channel):
    """Convert a Windows Event XML document into the CyberEen event format."""
    try:
        root = ET.fromstring(xml_data)

        event_id_text = root.findtext(
            "e:System/e:EventID", namespaces=EVENT_NAMESPACE
        )
        record_id_text = root.findtext(
            "e:System/e:EventRecordID", namespaces=EVENT_NAMESPACE
        )

        if event_id_text is None or record_id_text is None:
            return None

        event_id = int(event_id_text)
        record_id = int(record_id_text)
        computer = root.findtext(
            "e:System/e:Computer",
            default="unknown",
            namespaces=EVENT_NAMESPACE,
        )

        timestamp_node = root.find(
            "e:System/e:TimeCreated", EVENT_NAMESPACE
        )
        timestamp = (
            timestamp_node.attrib.get("SystemTime")
            if timestamp_node is not None
            else None
        )

        data = {}
        for item in root.findall("e:EventData/e:Data", EVENT_NAMESPACE):
            data[item.attrib.get("Name", "")] = item.text or ""

        # PowerShell 4104 can expose script text through UserData or
        # ScriptBlockText rather than the usual EventData/Data elements.
        if not data:
            for item in root.iter():
                if item.text and item.text.strip():
                    data[item.tag.split("}")[-1]] = item.text.strip()

        source_ip = data.get("IpAddress", "unknown")
        if source_ip in ("-", "::", "0.0.0.0", ""):
            source_ip = "unknown"

        subject = (
            data.get("SubjectUserName")
            or data.get("User")
            or "unknown"
        )
        target = (
            data.get("TargetUserName")
            or data.get("TargetUser")
            or subject
        )

        invalid_users = {"", "-", "unknown", "n/a"}
        if str(subject).strip().lower() in invalid_users:
            subject = "unknown"
        if str(target).strip().lower() in invalid_users:
            target = subject

        # PowerShell 4104 stores the executing user's SID under System/Security.
        if channel == "Microsoft-Windows-PowerShell/Operational":
            security_node = root.find(
                "e:System/e:Security",
                EVENT_NAMESPACE,
            )
            if security_node is not None:
                sid = security_node.attrib.get("UserID")
                resolved_username = resolve_windows_username(sid)
                if resolved_username != "unknown":
                    subject = resolved_username
                    target = resolved_username

        event_type = None
        outcome = "observed"
        message = ""

        if channel == "Security":
            mappings = {
                4624: ("login_success", "Successful Windows logon"),
                4625: ("login", "Failed Windows logon"),
                4634: ("account_logout", "Windows account logged off"),
                4648: ("explicit_credentials", "Explicit credentials used"),
                4672: ("privilege_assignment", "Special privileges assigned"),
                4688: ("process_creation", "New process created"),
                4698: ("scheduled_task_created", "Scheduled task created"),
                4720: ("account_created", "User account created"),
                4722: ("account_enabled", "User account enabled"),
                4726: ("account_deleted", "User account deleted"),
                4728: ("privileged_group_change", "Member added to global security group"),
                4732: ("privileged_group_change", "Member added to local security group"),
                4756: ("privileged_group_change", "Member added to universal security group"),
                4798: ("account_audit", "Account group membership enumerated"),
            }

            if event_id not in mappings:
                return None

            event_type, description = mappings[event_id]
            if event_id == 4624:
                outcome = "success"
            elif event_id == 4625:
                outcome = "failed"

            process = data.get("NewProcessName", "")
            command_line = data.get("CommandLine", "")
            task_name = data.get("TaskName", "")
            group_name = data.get("TargetUserName", "")

            # Extract caller details for account enumeration events (4798).
            caller_process = data.get("CallerProcessName", "")
            caller_process_id = data.get("CallerProcessId", "")

            # Filter only confirmed routine collector-generated processes.
            if event_id == 4688:
                normalized_process = process.lower().replace("/", "\\")
                normalized_command = command_line.lower().replace("/", "\\")

                if (
                    normalized_process.endswith("\\powershell.exe")
                    and is_collector_polling_script(command_line)
                ):
                    return {"record_id": record_id, "_ignored": True}

                if (
                    normalized_process.endswith("\\python.exe")
                    and "windows_collector.py" in normalized_command
                ):
                    return {"record_id": record_id, "_ignored": True}

                if (
                    normalized_process.endswith("\\docker.exe")
                    and "context ls" in normalized_command
                ):
                    return {"record_id": record_id, "_ignored": True}

            if event_id == 4798:
                hosted_services = get_services_for_pid(caller_process_id)
                service_info = ", ".join(hosted_services) if hosted_services else "Unknown"
                message = (
                    f"{description}. Event ID: {event_id}. "
                    f"Actor: {subject}. Target: {target}. "
                    f"Caller Process: {caller_process or 'Unknown'}. "
                    f"Caller PID: {caller_process_id or 'Unknown'}. "
                    f"Hosted Services: {service_info}. "
                    f"Computer: {computer}."
                )
            else:
                message = (
                    f"{description}. Event ID: {event_id}. "
                    f"Actor: {subject}. Target: {target}. "
                    f"Process: {process}. Command line: {command_line}. "
                    f"Task: {task_name}. Group: {group_name}. "
                    f"Computer: {computer}."
                )

        elif channel == "Microsoft-Windows-PowerShell/Operational":
            if event_id != 4104:
                return None

            script = (
                data.get("ScriptBlockText")
                or data.get("Message")
                or ""
            )

            if not script:
                script_parts = []
                for item in root.iter():
                    tag = item.tag.split("}")[-1]
                    if tag in ("ScriptBlockText", "Message") and item.text:
                        script_parts.append(item.text.strip())

                script = "\n".join(script_parts) or "Script content unavailable"

            # Suppress only the known polling command; keep other 4104 events.
            if is_collector_polling_script(script):
                return {"record_id": record_id, "_ignored": True}

            event_type = "powershell_script"
            message = (
                "PowerShell Script Block Logging event. "
                f"User: {subject}. Script content: {script[:12000]}. "
                f"Computer: {computer}."
            )

        elif channel == "System":
            if event_id != 7045:
                return None

            event_type = "service_install"
            service_name = data.get("ServiceName", "unknown")
            image_path = data.get("ImagePath", "unknown")
            account = data.get("AccountName", "unknown")
            message = (
                "New Windows service installed. "
                f"Service: {service_name}. Image path: {image_path}. "
                f"Account: {account}. Computer: {computer}."
            )
        else:
            return None

        # Add metadata before checking the final API message length.
        final_message = (
            f"[Channel: {channel}] [Event ID: {event_id}] "
            f"[Record ID: {record_id}] {message}"
        )

        max_message_length = 2000
        truncation_marker = " [TRUNCATED]"
        if len(final_message) > max_message_length:
            final_message = (
                final_message[:max_message_length - len(truncation_marker)]
                + truncation_marker
            )

        return {
            "record_id": record_id,
            "windows_event_id": event_id,
            "event_type": event_type,
            "source_ip": source_ip,
            "username": target,
            "message": final_message,
            "outcome": outcome,
            "occurred_at": timestamp,
        }

    except (ValueError, TypeError, ET.ParseError) as error:
        print(f"[PARSING ERROR] {error}")
        return None

def send_event(event):
    """Send an event to the API; keep local-only IDs out of the API payload."""
    payload = {
        key: value
        for key, value in event.items()
        if key not in {"record_id", "windows_event_id"}
    }

    try:
        headers = {
            "Authorization": f"Bearer {API_KEY}"
        } if API_KEY else {}

        response = requests.post(
            API_URL,
            json=payload,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
        )

        if response.ok:
            try:
                result = response.json()
            except ValueError:
                result = {}

            incident = result.get("incident")

            print(
                f"[SENT] Windows Event ID: {event['windows_event_id']} "
                f"| Type: {event['event_type']} "
                f"| API Status: {response.status_code} "
                f"| Detected: {result.get('detected')} "
                f"| Incident: {incident}"
            )
            return True

        print(f"[API ERROR] {response.status_code}: {response.text}")
        return False

    except requests.RequestException as error:
        print(f"[CONNECTION ERROR] {error}")
        return False




def main():
    state = load_state()

    # Establish an independent starting record ID for each channel.
    for channel, event_ids in CHANNELS.items():
        if channel not in state:
            records = get_events(channel, event_ids) or []
            record_ids = []

            for raw in records:
                event = parse_event(raw, channel)
                if event:
                    record_ids.append(event["record_id"])

            state[channel] = max(record_ids) if record_ids else 0
            print(f"[BASELINE] {channel}: {state[channel]}")

    save_state(state)

    print("\n[STARTED] Monitoring Windows event channels.")
    print(f"[INTERVAL] {POLL_INTERVAL} seconds")
    print(f"[CHANNELS] {list(CHANNELS.keys())}")
    print("Press CTRL+C to stop.\n")

    while True:
        try:
            for channel, event_ids in CHANNELS.items():
                raw_events = get_events(
                    channel,
                    event_ids,
                    state.get(channel, 0)
                ) or []

                events_to_process = []

                for raw in raw_events:
                    event = parse_event(raw, channel)

                    if event and event["record_id"] > state.get(channel, 0):
                        events_to_process.append(event)

                events_to_process.sort(
                    key=lambda item: item["record_id"]
                )

                for event in events_to_process:
                    if event.get("_ignored"):
                        state[channel] = event["record_id"]
                        save_state(state)
                        continue

                    if not send_event(event):
                        print(
                            f"[PAUSED] {channel}: "
                            "Will retry on the next polling cycle."
                        )
                        break

                    state[channel] = event["record_id"]
                    save_state(state)

            time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:
            print("\n[STOPPED] Collector stopped.")
            break

        except Exception as error:
            print(f"[COLLECTOR ERROR] {error}")
            time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
