from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
import re

_failed_logins = defaultdict(deque)
_password_spray_attempts = defaultdict(deque)
_login_correlation = defaultdict(deque)
_port_activity = defaultdict(deque)
_account_enumeration_activity = defaultdict(deque)
_account_enumeration_last_alert = {}



def cleanup_detection_state(now=None):
    """Remove expired entries and inactive tracking keys."""

    if now is None:
        now = datetime.now(timezone.utc)

    login_cutoff = now - timedelta(minutes=5)
    port_cutoff = now - timedelta(minutes=2)
    account_cutoff = now - timedelta(seconds=60)

    # Clean failed login tracking
    for key, attempts in list(_failed_logins.items()):
        while attempts and attempts[0] < login_cutoff:
            attempts.popleft()

        if not attempts:
            del _failed_logins[key]

    # Clean password spray tracking
    for key, attempts in list(_password_spray_attempts.items()):
        while attempts and attempts[0][0] < login_cutoff:
            attempts.popleft()

        if not attempts:
            del _password_spray_attempts[key]

    # Clean successful-login correlation tracking
    for key, attempts in list(_login_correlation.items()):
        while attempts and attempts[0] < login_cutoff:
            attempts.popleft()

        if not attempts:
            del _login_correlation[key]

    # Clean port activity tracking
    for key, activity in list(_port_activity.items()):
        while activity and activity[0][0] < port_cutoff:
            activity.popleft()

        if not activity:
            del _port_activity[key]

    # Clean account enumeration tracking
    for key, activity in list(_account_enumeration_activity.items()):
        while activity and activity[0][0] < account_cutoff:
            activity.popleft()

        if not activity:
            del _account_enumeration_activity[key]

    # Clean expired alert cooldown records separately
    for key, last_alert in list(_account_enumeration_last_alert.items()):
        if (
            now - last_alert >= timedelta(minutes=5)
            and key not in _account_enumeration_activity
        ):
            del _account_enumeration_last_alert[key]


def detection_result(detected, severity, title="", rule_id=None, reason=""):
    return {
        "detected": detected,
        "severity": severity,
        "title": title,
        "rule_id": rule_id,
        "reason": reason
    }


def analyze_event(event):
    event_type = str(event.event_type or "").lower().strip()
    outcome = str(event.outcome or "").lower().strip()
    source_ip = str(event.source_ip or "").strip()
    username = str(event.username or "").strip().lower()
    message = str(event.message or "")
    text = f"{event_type} {message}".lower()

    now = datetime.now(timezone.utc)


    # Account enumeration correlation

    # Account enumeration correlation
    if event_type == "account_audit":
        caller_match = re.search(
            r"Caller Process:\s*(.*?)\.\s*Caller PID:\s*([^\s.]+)",
            message,
            re.IGNORECASE
        )

        if not caller_match or not username:
            return detection_result(
                False,
                "low",
                "",
                None,
                "Account enumeration recorded; caller details unavailable."
            )

        caller_process = caller_match.group(1).strip().lower()
        caller_pid = caller_match.group(2).strip().lower()

        correlation_key = (caller_process, caller_pid)
        activity = _account_enumeration_activity[correlation_key]

        cutoff = now - timedelta(seconds=60)

        while activity and activity[0][0] < cutoff:
            activity.popleft()

        activity.append((now, username))

        unique_targets = {
            target for timestamp, target in activity
        }

        last_alert = _account_enumeration_last_alert.get(
            correlation_key
        )

        if (
            len(unique_targets) >= 6
            and (
                last_alert is None
                or now - last_alert >= timedelta(seconds=60)
            )
        ):
            

            return detection_result(
                True,
                "medium",
                "Repeated account group enumeration detected",
                "ACCOUNT_ENUMERATION_BURST",
                f"{len(unique_targets)} unique accounts enumerated "
                f"within 60 seconds. "
                f"Process: {caller_process}. PID: {caller_pid}."
            )

        if (
            len(unique_targets) >= 6
            and last_alert is not None
            and now - last_alert < timedelta(seconds=60)
        ):
            remaining = max(
                0,
                int(60 - (now - last_alert).total_seconds())
            )

            return detection_result(
                False,
                "low",
                "",
                None,
                f"Account enumeration threshold reached "
                f"({len(unique_targets)} unique accounts), "
                f"but alert cooldown is active. "
                f"Retry alert eligibility in approximately "
                f"{remaining} seconds. "
                f"Process: {caller_process}. PID: {caller_pid}."
            )

        return detection_result(
            False,
            "low",
            "",
            None,
            f"Account enumeration recorded. "
            f"{len(unique_targets)}/6 unique accounts in 60 seconds."
        )


    valid_ip = source_ip.lower() not in {
        "", "unknown", "none", "null", "-", "0.0.0.0", "::"
    }

    failed = outcome in {
        "failure", "failed", "fail", "unsuccessful"
    }

    successful = outcome in {
        "success", "successful", "succeeded"
    }

    
    # 1. Track failed authentication
    if failed:
        cutoff = now - timedelta(minutes=5)

        if username:
            # Track brute-force attempts per IP and username
            login_key = (source_ip.lower(), username)

            attempts = _failed_logins[login_key]

            while attempts and attempts[0] < cutoff:
                attempts.popleft()

            attempts.append(now)

            # Track password spraying per source IP
            spray = _password_spray_attempts[source_ip.lower()]

            while spray and spray[0][0] < cutoff:
                spray.popleft()

            spray.append((now, username))

            # Track successful login correlation
            correlation = _login_correlation[login_key]

            while correlation and correlation[0] < cutoff:
                correlation.popleft()

            correlation.append(now)

    # 2. Password spraying
    if failed and username:
        spray = _password_spray_attempts[source_ip.lower()]
        unique_users = {item[1] for item in spray}

        if len(unique_users) >= 5:
            return detection_result(
                True, "high",
                "Possible password spraying activity",
                "PASSWORD_SPRAY",
                f"Failed logins against {len(unique_users)} usernames "
                f"from {source_ip} within five minutes."
            )

    # 3. Brute force
    if failed and username:
        login_key = (source_ip.lower(), username)
        attempts = _failed_logins[login_key]

        if len(attempts) >= 5:
            return detection_result(
                True, "high",
                "Possible brute-force login activity",
                "BRUTE_FORCE",
                f"{len(attempts)} failed logins for {username} "
                f"from {source_ip} within five minutes."
            )

    # 4. Successful login after repeated failures
    if successful and valid_ip and username:
        key = (source_ip.lower(), username)
        attempts = _login_correlation[key]
        cutoff = now - timedelta(minutes=5)

        while attempts and attempts[0] < cutoff:
            attempts.popleft()

        if len(attempts) >= 5:
            count = len(attempts)
            attempts.clear()

            return detection_result(
                True, "high",
                "Suspicious successful login after repeated failures",
                "SUSPICIOUS_LOGIN_AFTER_FAILURES",
                f"Successful login for {username} from {source_ip} "
                f"after {count} failed attempts."
            )

    # 5. Explicit port scan
    if event_type in {"port_scan", "port-scan", "network_scan"}:
        return detection_result(
            True, "high",
            "Possible port scanning activity",
            "PORT_SCAN",
            f"Port scan indicator reported from {source_ip}."
        )

    # 6. Multiple destination ports against the same target
    if (
        event_type in {
            "connection", "network_connection",
            "tcp_connection", "firewall_connection"
        }
        and getattr(event, "destination_port", None) is not None
        and valid_ip
    ):
        destination_ip = str(
            getattr(event, "destination_ip", "") or ""
        ).strip()

        valid_destination_ip = destination_ip.lower() not in {
            "", "unknown", "none", "null", "-", "0.0.0.0", "::"
        }

        if valid_destination_ip:
            scan_key = (
                source_ip.lower(),
                destination_ip.lower()
            )

            activity = _port_activity[scan_key]
            cutoff = now - timedelta(minutes=2)

            while activity and activity[0][0] < cutoff:
                activity.popleft()

            activity.append((now, event.destination_port))
            ports = {item[1] for item in activity}

            if len(ports) >= 8:
                return detection_result(
                    True, "high",
                    "Possible port scanning activity",
                    "PORT_SCAN",
                    f"{len(ports)} unique destination ports from "
                    f"{source_ip} targeting {destination_ip}: "
                    f"{sorted(ports)}"
                )
            
    # 7. Malware indicators
    if event_type in {
        "malware", "malware_alert", "malware_detected"
    }:
        return detection_result(
            True, "critical",
            "Malware alert reported",
            "MALWARE",
            f"Malware indicator from {source_ip}. Details: {message}"
        )


    # 8. Suspicious PowerShell activity
    powershell_event = event_type in {
        "powershell_script",
        "powershell_execution",
        "suspicious_powershell",
    }

    suspicious_powershell_patterns = [
        r"-enc(?:odedcommand)?\b",
        r"frombase64string",
        r"downloadstring",
        r"invoke-expression",
        r"\biex\b",
        r"invoke-webrequest",
        r"start-bitstransfer",
        r"-executionpolicy\s+bypass",
        r"-windowstyle\s+hidden",
        r"-w\s+hidden",
        r"reflection\.assembly",
    ]

    if powershell_event and any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in suspicious_powershell_patterns
    ):
        return detection_result(
            True,
            "high",
            "Suspicious PowerShell execution detected",
            "SUSPICIOUS_POWERSHELL",
            f"Suspicious PowerShell command pattern detected: {message}",
        )

    # 9. Suspicious process execution
    if event_type == "process_creation":
        suspicious_process_patterns = [
            r"powershell(?:\.exe)?\s+.*-enc(?:odedcommand)?\b",
            r"powershell(?:\.exe)?\s+.*-executionpolicy\s+bypass",
            r"cmd(?:\.exe)?\s+/c\s+.*powershell",
            r"rundll32(?:\.exe)?\s+.*javascript:",
            r"mshta(?:\.exe)?\s+https?://",
            r"regsvr32(?:\.exe)?\s+.*https?://",
        ]

        if any(
            re.search(pattern, text, re.IGNORECASE)
            for pattern in suspicious_process_patterns
        ):
            return detection_result(
                True,
                "high",
                "Suspicious process execution detected",
                "SUSPICIOUS_PROCESS",
                f"Suspicious process command line: {message}",
            )

    # 9.1 Known routine process classification
    if event_type == "process_creation":
        normalized_message = message.lower().replace("/", "\\")

        if (
            "process: c:\\windows\\system32\\conhost.exe" in normalized_message
            and "command line: \\??\\c:\\windows\\system32\\conhost.exe 0xffffffff -forcev1" in normalized_message
        ):
            return detection_result(
                False,
                "low",
                "",
                None,
                "Known Windows Console Host activity recorded for audit.",
            )

        if (
            "process: c:\\program files\\mcafee\\wps\\" in normalized_message
            and "\\sustainability\\mc-sustainability.exe" in normalized_message
        ):
            return detection_result(
                False,
                "low",
                "",
                None,
                "Recognized McAfee component path recorded for audit; "
                "signature verification was performed separately.",
            )



    # 10. Privileged logon monitoring
    if event_type == "privilege_assignment":
        if "actor: system" in message.lower():
            return detection_result(
                False,
                "low",
                "",
                None,
                "Routine SYSTEM privilege assignment recorded for audit.",
            )

        return detection_result(
            False,
            "low",
            "",
            None,
            "Privilege assignment recorded for audit. "
            "Requires additional context before alerting.",
        )

    # 11. Privileged group membership
    if event_type == "privileged_group_change":
        return detection_result(
            True,
            "high",
            "Privileged security group membership changed",
            "PRIVILEGED_GROUP_CHANGE",
            message,
        )

    # 12. Service installation risk assessment
    if event_type == "service_install":
        suspicious_service_patterns = [
            r"\\users\\public\\",
            r"\\appdata\\local\\temp\\",
            r"\\windows\\temp\\",
            r"powershell(?:\.exe)?",
            r"cmd(?:\.exe)?",
            r"mshta(?:\.exe)?",
            r"https?://",
            r"\\\\",
        ]

        if any(
            re.search(pattern, message, re.IGNORECASE)
            for pattern in suspicious_service_patterns
        ):
            return detection_result(
                True,
                "high",
                "Suspicious Windows service installation detected",
                "SUSPICIOUS_SERVICE_INSTALL",
                f"Service installation contains suspicious indicators: {message}",
            )

        return detection_result(
            False,
            "low",
            "",
            None,
            "Service installation recorded for audit. "
            "No configured suspicious indicator matched.",
        )

    # 13. Scheduled task creation
    if event_type == "scheduled_task_created":
        return detection_result(
            True, "medium",
            "New scheduled task created",
            "SCHEDULED_TASK_CREATION",
            message
        )

    # 14. Existing account monitoring
    account_changes = {
        "account_created": "User account creation",
        "account_enabled": "User account enabled",
        "account_deleted": "User account deletion",
        "group_membership_change": "Security group membership changed"
    }

    if event_type in account_changes:
        action = account_changes[event_type]

        return detection_result(
            True, "medium",
            f"Security account change: {action}",
            "ACCOUNT_CHANGE",
            f"{action}. User: {username}. Details: {message}"
        )

    return detection_result(
        False, "low", "", None,
        "No configured detection rule matched."
    )