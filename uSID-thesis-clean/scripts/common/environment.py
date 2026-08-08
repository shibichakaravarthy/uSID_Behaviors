#!/usr/bin/env python3
"""What the machine and the lab were, at the moment an experiment ran.

An experiment is reproducible only against a stated environment. The framework
already records what was *declared* - the Dockerfile's FRR version, the topology
file, the config files - but a declaration is not what ran. An image rebuilt six
weeks later from the same Dockerfile can carry a different FRR; a host kernel
without `seg6local` NEXT-CSID support fails in ways that look like a
misconfigured lab. This module asks the running system what it actually is, so
the answer travels with the evidence.

Nothing here judges. It records, and where it cannot record something it says so
rather than guessing.
"""

import platform
import shutil
import subprocess
from datetime import datetime, timezone

# What a value becomes when the question could not be answered. Distinct from
# None, which would be indistinguishable from a field nobody asked for.
UNAVAILABLE = "unavailable"


def _run(argv, timeout=30):
    """Run a command and return its stripped stdout, or None if it failed."""
    if not shutil.which(argv[0]):
        return None
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def _first_line(text):
    if not text:
        return None
    return text.splitlines()[0].strip()


def host_environment():
    """The machine the lab ran on."""
    # The kernel is the SRv6 dataplane. Its version is the single most useful
    # fact for anyone reproducing a result, because `seg6local` behaviour and
    # flavor support are kernel features.
    memory = None
    try:
        with open("/proc/meminfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    kilobytes = int(line.split()[1])
                    memory = round(kilobytes / 1024 / 1024, 1)
                    break
    except (OSError, ValueError, IndexError):
        memory = None

    model = None
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("model name"):
                    model = line.split(":", 1)[1].strip()
                    break
    except (OSError, IndexError):
        model = None

    return {
        "kernel": platform.release() or UNAVAILABLE,
        "kernel_version": _first_line(_run(["uname", "-v"])) or UNAVAILABLE,
        "architecture": platform.machine() or UNAVAILABLE,
        "cpu_model": model or UNAVAILABLE,
        "cpu_count": _cpu_count(),
        "memory_gb": memory if memory is not None else UNAVAILABLE,
        "python": platform.python_version(),
    }


def _cpu_count():
    try:
        import os
        return os.cpu_count() or UNAVAILABLE
    except Exception:
        return UNAVAILABLE


def _containerlab_version():
    """The containerlab version, pulled out of its decorated banner.

    `containerlab version` prints an ASCII-art logo with ANSI colour around a
    single `version: X.Y.Z` line. Storing the banner verbatim would put escape
    sequences in the evidence, so read the one line that carries the answer.
    """
    for command in (["containerlab", "version"], ["clab", "version"]):
        output = _run(command)
        if not output:
            continue
        for line in output.splitlines():
            stripped = line.strip()
            if stripped.startswith("version:"):
                return stripped.split(":", 1)[1].strip()
    return None


def tooling_environment():
    """The versions of the tools that build and drive the lab."""
    return {
        "docker": _first_line(_run(["docker", "--version"])) or UNAVAILABLE,
        "containerlab": _containerlab_version() or UNAVAILABLE,
        "tcpdump": _first_line(_run(["tcpdump", "--version"])) or UNAVAILABLE,
    }


def image_identity(image):
    """The digest and creation date of a built image, not just its tag.

    A tag is a name the builder chose; the digest is what actually ran. Two runs
    tagged `frr-usid:10.6.0` months apart are not necessarily the same software,
    and only the digest can tell them apart.
    """
    record = {"tag": image}

    digest = _run(["docker", "image", "inspect", "-f", "{{.Id}}", image])
    if not digest:
        record["present"] = False
        record["digest"] = UNAVAILABLE
        return record

    record["present"] = True
    record["digest"] = digest
    created = _run(["docker", "image", "inspect", "-f", "{{.Created}}", image])
    record["created"] = created or UNAVAILABLE
    size = _run(["docker", "image", "inspect", "-f", "{{.Size}}", image])
    if size and size.isdigit():
        record["size_mb"] = round(int(size) / 1024 / 1024, 1)
    return record


def routing_daemon_version(container):
    """The FRR version as the running router reports it, not as declared."""
    output = _run(["docker", "exec", container, "vtysh", "-c", "show version"], timeout=45)
    if not output:
        return UNAVAILABLE
    return _first_line(output)


def container_kernel(container):
    """The kernel the container sees. Shared with the host under containerlab,
    recorded so that assumption is visible rather than implied."""
    return _first_line(_run(["docker", "exec", container, "uname", "-r"])) or UNAVAILABLE


def capture(images=(), sample_container=None):
    """One environment record, ready to write beside a run's evidence.

    Args:
        images: image tags to identify by digest.
        sample_container: a running router to ask for the routing-daemon
            version. One is enough: the lab builds every router from one image.
    """
    record = {
        "captured": datetime.now(timezone.utc).isoformat(),
        "host": host_environment(),
        "tooling": tooling_environment(),
    }

    if images:
        record["images"] = [image_identity(image) for image in images]

    if sample_container:
        record["lab"] = {
            "sampled_from": sample_container,
            "frr_version": routing_daemon_version(sample_container),
            "container_kernel": container_kernel(sample_container),
        }

    return record
