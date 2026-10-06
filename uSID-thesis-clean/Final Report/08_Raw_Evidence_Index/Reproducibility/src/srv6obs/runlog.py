"""The experiment log (requirement §25).

One log per run, written to ``<run_dir>/experiment.log`` and echoed to the
terminal, so that what happened during a run is recoverable from the run
directory alone months later.

Deliberately plain: the standard library's ``logging`` module with two
handlers and no custom classes. Every stage boundary, every command issued to
the laboratory, every warning and every error goes through ``step()``,
``warn()`` or ``error()`` here rather than through ``print``.
"""

from __future__ import annotations

import logging
from pathlib import Path

LOG_FORMAT = "%(asctime)s  %(levelname)-7s  %(message)s"
TIME_FORMAT = "%Y-%m-%dT%H:%M:%S%z"

_logger = logging.getLogger("srv6obs")


def start(log_path: Path | None = None, verbose: bool = True) -> logging.Logger:
    """Begin logging. Call once per run, before anything else happens.

    *log_path* is the file to write to; ``None`` logs to the terminal only,
    which is what a dry run does since it creates no run directory.
    """
    _logger.setLevel(logging.DEBUG)
    # Handlers are replaced rather than added to, so running two experiments in
    # one Python process does not write the second one's log into the first
    # one's file.
    for handler in list(_logger.handlers):
        _logger.removeHandler(handler)
        handler.close()

    formatter = logging.Formatter(LOG_FORMAT, TIME_FORMAT)

    console = logging.StreamHandler()
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(formatter)
    _logger.addHandler(console)

    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        to_file = logging.FileHandler(log_path, encoding="utf-8")
        to_file.setLevel(logging.DEBUG)
        to_file.setFormatter(formatter)
        _logger.addHandler(to_file)

    return _logger


def step(message: str) -> None:
    """One pipeline stage boundary."""
    _logger.info(message)


def detail(message: str) -> None:
    """Something worth recording but not worth a line on a quiet terminal."""
    _logger.debug(message)


def warn(message: str) -> None:
    """Something the reader must know about the data this run produced."""
    _logger.warning(message)


def error(message: str) -> None:
    """Something that stopped the run, or damaged its evidence."""
    _logger.error(message)


def flush() -> None:
    """Flush every active handler before an integrity manifest is computed."""
    for handler in _logger.handlers:
        handler.flush()
