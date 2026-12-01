"""Bounded HTTP transport and source loading."""

from __future__ import annotations
from typing import Callable

import argparse
import json
import multiprocessing
import time
import urllib.parse
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from .constants import (
    GENERATED_ARTIFACT_FILENAMES,
    USER_AGENT,
)
from .common import (
    Phase0Error,
    ProgressCallback,
    _emit,
)


def _display_source(source: str) -> str:
    """Return a log-safe source label without URL query strings or fragments."""
    parsed = urllib.parse.urlparse(source)
    if parsed.scheme in {"http", "https"}:
        return urllib.parse.urlunparse(
            (parsed.scheme, parsed.netloc, parsed.path, "", "", "")
        )
    return str(Path(source).expanduser())


def _validate_source_filename(filename: str) -> str:
    """Validate a source basename before using it as an output filename."""
    if (
        not filename
        or filename in {".", ".."}
        or "/" in filename
        or "\\" in filename
        or any(ord(character) < 32 for character in filename)
    ):
        raise Phase0Error("CSAF URL must end with a safe JSON filename")
    if not filename.casefold().endswith(".json"):
        raise Phase0Error("CSAF URL must end with a .json filename")
    if filename.casefold() in GENERATED_ARTIFACT_FILENAMES:
        raise Phase0Error(
            f"CSAF filename conflicts with a generated artifact: {filename}"
        )
    return filename


def _source_filename_from_url(source_url: str) -> str:
    """Return the decoded published basename from an HTTP(S) source URL."""
    parsed = urllib.parse.urlparse(source_url)
    encoded_name = parsed.path.rsplit("/", 1)[-1]
    return _validate_source_filename(urllib.parse.unquote(encoded_name))


def _report_filename(source_filename: str) -> str:
    """Derive the standalone report name from the published CSAF basename."""
    stem = source_filename[:-5]
    if stem.casefold().endswith("csaf") and len(stem) > 4:
        stem = stem[:-4]
    return f"report-{stem}.html"


def _https_url(value: str) -> str:
    """Argparse type enforcing the public CLI's remote-source contract."""
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme != "https" or not parsed.netloc:
        raise argparse.ArgumentTypeError("--url must be a valid HTTPS URL")
    if parsed.username is not None or parsed.password is not None:
        raise argparse.ArgumentTypeError("--url must not contain credentials")
    try:
        _source_filename_from_url(value)
    except Phase0Error as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    return value


def _urlopen_worker(
    connection: Any,
    url: str,
    headers: dict[str, str],
    timeout: float,
) -> None:
    """Read one URL in an isolated process so the parent can enforce a deadline."""
    try:
        request = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(request, timeout=timeout) as response:
            connection.send((True, response.status, response.read(), ""))
    except BaseException as exc:
        connection.send((False, 0, b"", f"{type(exc).__name__}: {exc}"))
    finally:
        connection.close()


def _open_url_with_deadline(
    url: str,
    headers: dict[str, str],
    timeout: float,
    label: str,
    worker: Callable | None = None,
) -> tuple[int, bytes]:
    available_methods = multiprocessing.get_all_start_methods()
    context = multiprocessing.get_context(
        "fork" if "fork" in available_methods else "spawn"
    )
    receive, send = context.Pipe(duplex=False)
    process = context.Process(
        target=worker or _urlopen_worker,
        args=(send, url, headers, timeout),
        daemon=True,
    )
    process.start()
    send.close()
    try:
        if not receive.poll(timeout):
            process.terminate()
            process.join(timeout=1)
            if process.is_alive() and hasattr(process, "kill"):
                process.kill()
                process.join(timeout=1)
            raise TimeoutError(f"{label} exceeded the {timeout:g}s hard timeout")
        succeeded, status, data, error = receive.recv()
        process.join(timeout=1)
        if not succeeded:
            raise Phase0Error(error)
        return int(status), bytes(data)
    finally:
        receive.close()
        if process.is_alive():
            process.terminate()
            process.join(timeout=1)


def _http_bytes(
    url: str,
    timeout: float,
    retries: int,
    progress: ProgressCallback | None = None,
    label: str = "remote source",
    accept: str = "*/*",
    extra_headers: Mapping[str, str] | None = None,
    _worker: Callable | None = None,
) -> bytes:
    last_error: Exception | None = None
    headers = {"Accept": accept, "User-Agent": USER_AGENT}
    if extra_headers:
        headers.update(extra_headers)
    for attempt in range(retries + 1):
        _emit(
            progress,
            "INFO",
            f"Downloading {label} (attempt {attempt + 1}/{retries + 1}, "
            f"timeout {timeout:g}s)",
        )
        try:
            status, data = _open_url_with_deadline(url, headers, timeout, label, worker=_worker)
            if status != 200:
                raise Phase0Error(
                    f"HTTP {status} returned by {_display_source(url)}"
                )
            _emit(progress, "INFO", f"Downloaded {label}: {len(data):,} bytes")
            return data
        except Exception as exc:  # source failure is reported in the artefacts
            last_error = exc
            _emit(progress, "WARN", f"{label} attempt failed: {exc}")
            if attempt < retries:
                time.sleep(2**attempt)
    raise Phase0Error(
        f"Unable to read {_display_source(url)} after {retries + 1} "
        f"attempt(s): {last_error}"
    )


def _http_json(
    url: str,
    timeout: float,
    retries: int,
    progress: ProgressCallback | None = None,
    label: str = "remote JSON source",
    extra_headers: Mapping[str, str] | None = None,
) -> Any:
    raw = _http_bytes(
        url,
        timeout,
        retries,
        progress,
        label,
        accept="application/json",
        extra_headers=extra_headers,
    )
    try:
        return json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Phase0Error(f"Invalid JSON returned by {label}: {exc}") from exc


def _read_source(source: str, timeout: float) -> tuple[bytes, str, str]:
    parsed = urllib.parse.urlparse(source)
    if parsed.scheme in {"http", "https"}:
        request = urllib.request.Request(
            source,
            headers={"Accept": "application/json", "User-Agent": USER_AGENT},
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                if response.status != 200:
                    raise Phase0Error(
                        f"CSAF source returned HTTP {response.status}: {source}"
                    )
                raw = response.read()
        except Phase0Error:
            raise
        except Exception as exc:
            raise Phase0Error(f"Unable to read CSAF source {source}: {exc}") from exc
        filename = _source_filename_from_url(source)
        return raw, filename, source

    path = Path(source).expanduser()
    if not path.is_file():
        raise Phase0Error(f"CSAF file does not exist: {path}")
    return path.read_bytes(), _validate_source_filename(path.name), ""
