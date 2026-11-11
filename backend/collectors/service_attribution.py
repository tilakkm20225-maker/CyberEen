
import subprocess
import time
from threading import Lock

_CACHE = {}
_CACHE_TTL_SECONDS = 30
_CACHE_LOCK = Lock()


def get_services_for_pid(pid):
    """Return Windows service names hosted by a PID.

    Results are cached briefly because Windows can reuse PIDs.
    An empty result means attribution is unavailable, not that
    the process is confirmed to have no services.
    """
    if not pid:
        return []

    try:
        normalized_pid = int(str(pid).strip(), 0)
    except (TypeError, ValueError):
        return []

    if normalized_pid <= 0:
        return []

    now = time.monotonic()

    with _CACHE_LOCK:
        cached = _CACHE.get(normalized_pid)

        if cached and now - cached[0] < _CACHE_TTL_SECONDS:
            return list(cached[1])

    try:
        result = subprocess.run(
            [
                "tasklist",
                "/svc",
                "/fi",
                f"PID eq {normalized_pid}",
                "/fo",
                "csv",
                "/nh",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )

        services = []

        for line in result.stdout.splitlines():
            columns = [part.strip().strip('"') for part in line.split('","')]

            if len(columns) >= 3:
                reported_pid = columns[1]
                service_names = columns[2]

                if reported_pid.isdigit() and int(reported_pid) == normalized_pid:
                    if service_names and service_names.lower() != "n/a":
                        services = [
                            name.strip()
                            for name in service_names.split(",")
                            if name.strip()
                        ]
                    break

        with _CACHE_LOCK:
            _CACHE[normalized_pid] = (now, services)

        return services

    except (OSError, subprocess.SubprocessError):
        return []
