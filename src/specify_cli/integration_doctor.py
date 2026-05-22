"""Read-only diagnostics for project integration state."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .integration_state import (
    INTEGRATION_JSON,
    IntegrationReadError,
    default_integration_key,
    installed_integration_keys,
    try_read_integration_json,
)
from .integrations import INTEGRATION_REGISTRY
from .integrations.manifest import IntegrationManifest, _sha256

_MANIFEST_READ_ERRORS = (ValueError, FileNotFoundError, OSError, UnicodeDecodeError)
_SHARED_MANIFEST_KEY = "speckit"


def _finding(
    severity: str,
    code: str,
    message: str,
    *,
    integration: str | None = None,
    path: str | None = None,
    suggestion: str | None = None,
) -> dict[str, str]:
    item = {
        "severity": severity,
        "code": code,
        "message": message,
    }
    if integration:
        item["integration"] = integration
    if path:
        item["path"] = path
    if suggestion:
        item["suggestion"] = suggestion
    return item


def _status(findings: list[dict[str, str]]) -> str:
    if any(item["severity"] == "error" for item in findings):
        return "error"
    if findings:
        return "warning"
    return "ok"


def _integration_state_error_message(error: IntegrationReadError) -> str:
    if error.kind == "decode":
        return f"{INTEGRATION_JSON} contains invalid JSON or is not valid UTF-8."
    if error.kind == "os":
        return f"Could not read {INTEGRATION_JSON}."
    if error.kind == "not_object":
        return f"{INTEGRATION_JSON} must contain a JSON object, got {error.detail}."
    if error.kind == "schema_too_new":
        return (
            f"{INTEGRATION_JSON} uses integration state schema {error.schema}, "
            "which is newer than this CLI supports."
        )
    return f"Could not inspect {INTEGRATION_JSON}."


def _safe_manifest_file(project_root: Path, rel: str) -> Path | None:
    rel_path = Path(rel)
    if rel_path.is_absolute() or ".." in rel_path.parts:
        return None
    candidate = project_root / rel_path
    try:
        candidate.parent.resolve(strict=False).relative_to(project_root.resolve())
    except (OSError, ValueError):
        return None
    return candidate


def _manifest_file_diagnostics(
    manifest: IntegrationManifest,
) -> tuple[list[str], list[str], list[str], list[str]]:
    missing: list[str] = []
    modified: list[str] = []
    invalid: list[str] = []
    valid: list[str] = []

    for rel, expected_hash in manifest.files.items():
        path = _safe_manifest_file(manifest.project_root, rel)
        if path is None:
            invalid.append(rel)
            continue
        valid.append(rel)
        if not path.exists():
            missing.append(rel)
            continue
        if path.is_symlink() or not path.is_file():
            modified.append(rel)
            continue
        try:
            if _sha256(path) != expected_hash:
                modified.append(rel)
        except OSError:
            modified.append(rel)

    return missing, modified, invalid, valid


def _default_not_installed_from_raw_state(project_root: Path) -> str | None:
    raw_state = json.loads((project_root / INTEGRATION_JSON).read_text(encoding="utf-8"))
    if not isinstance(raw_state.get("installed_integrations"), list):
        return None

    raw_default = default_integration_key(raw_state)
    raw_installed = installed_integration_keys(raw_state)
    if raw_default and raw_default not in raw_installed:
        return raw_default
    return None


def _manifest_summary(
    manifest_path: Path,
    project_root: Path,
    *,
    readable: bool,
    tracked_files: int = 0,
    missing_files: list[str] | None = None,
    modified_files: list[str] | None = None,
    invalid_files: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "manifest": manifest_path.relative_to(project_root).as_posix(),
        "readable": readable,
        "tracked_files": tracked_files,
        "missing_files": missing_files or [],
        "modified_files": modified_files or [],
        "invalid_files": invalid_files or [],
    }


def _manifest_owner(key: str) -> str:
    if key == _SHARED_MANIFEST_KEY:
        return "shared Spec Kit infrastructure"
    return f"integration '{key}'"


def _manifest_suggestion(key: str, default_key: str | None) -> str:
    if key == _SHARED_MANIFEST_KEY:
        if default_key and default_key in INTEGRATION_REGISTRY:
            return f"Run `specify integration upgrade {default_key}` to regenerate shared managed files."
        return "Run `specify init --here --force` to regenerate shared managed files."
    return f"Run `specify integration upgrade {key}` or reinstall the integration."


def diagnose_integration_project(project_root: Path) -> dict[str, Any]:
    """Return a machine-readable integration health report for *project_root*."""
    findings: list[dict[str, str]] = []
    state, error = try_read_integration_json(project_root)
    if error is not None:
        findings.append(
            _finding(
                "error",
                "integration-state-unreadable",
                _integration_state_error_message(error),
                path=INTEGRATION_JSON,
                suggestion=f"Fix or delete {INTEGRATION_JSON}, then retry.",
            )
        )
        return _build_report(None, [], findings, {}, True)

    if state is None:
        findings.append(
            _finding(
                "error",
                "integration-state-missing",
                f"{INTEGRATION_JSON} is missing.",
                path=INTEGRATION_JSON,
                suggestion="Run `specify integration install <key>` to install an integration.",
            )
        )
        return _build_report(None, [], findings, {}, True)

    default_key = default_integration_key(state)
    installed_keys = installed_integration_keys(state)
    if not installed_keys:
        findings.append(
            _finding(
                "warning",
                "no-installed-integrations",
                "No installed integrations are recorded.",
                suggestion="Run `specify integration install <key>` to install one.",
            )
        )
        return _build_report(default_key, installed_keys, findings, {}, True)

    if default_key is None:
        findings.append(
            _finding(
                "error",
                "default-integration-missing",
                "No default integration is recorded.",
                suggestion="Run `specify integration use <key>` after choosing an installed integration.",
            )
        )

    raw_default_not_installed = _default_not_installed_from_raw_state(project_root)
    if raw_default_not_installed:
        findings.append(
            _finding(
                "error",
                "default-integration-not-installed",
                (
                    f"Default integration '{raw_default_not_installed}' is not listed "
                    "in installed_integrations."
                ),
                integration=raw_default_not_installed,
                suggestion="Run `specify integration use <key>` for an installed integration, or reinstall the default integration.",
            )
        )

    known_installed = [key for key in installed_keys if key in INTEGRATION_REGISTRY]
    unknown_installed: list[str] = []
    for key in installed_keys:
        if key not in INTEGRATION_REGISTRY:
            unknown_installed.append(key)
            findings.append(
                _finding(
                    "error",
                    "unknown-integration",
                    f"Integration '{key}' is installed but is not known to this CLI.",
                    integration=key,
                    suggestion="Upgrade Spec Kit, or uninstall the stale integration metadata.",
                )
            )

    unsafe = [
        key for key in known_installed
        if not getattr(INTEGRATION_REGISTRY[key], "multi_install_safe", False)
    ]
    if len(installed_keys) > 1:
        unsafe.extend(unknown_installed)

    if len(installed_keys) > 1 and unsafe:
        findings.append(
            _finding(
                "error",
                "unsafe-multi-install",
                (
                    "Installed integrations are not all declared multi-install safe: "
                    + ", ".join(sorted(unsafe))
                ),
                suggestion="Use `specify integration use <key>` to change defaults, or `switch` only when replacing integrations.",
            )
        )

    manifest_files_by_path: dict[str, list[str]] = {}
    manifest_summaries: dict[str, dict[str, Any]] = {}
    manifest_keys = list(installed_keys)
    if _SHARED_MANIFEST_KEY not in manifest_keys:
        manifest_keys.append(_SHARED_MANIFEST_KEY)

    for key in manifest_keys:
        owner = _manifest_owner(key)
        manifest_path = project_root / ".specify" / "integrations" / f"{key}.manifest.json"
        if not manifest_path.exists():
            findings.append(
                _finding(
                    "error",
                    "manifest-missing",
                    f"Manifest for {owner} is missing.",
                    integration=key,
                    path=manifest_path.relative_to(project_root).as_posix(),
                    suggestion=_manifest_suggestion(key, default_key),
                )
            )
            manifest_summaries[key] = _manifest_summary(
                manifest_path,
                project_root,
                readable=False,
            )
            continue

        try:
            manifest = IntegrationManifest.load(key, project_root)
        except _MANIFEST_READ_ERRORS as exc:
            manifest_summaries[key] = _manifest_summary(
                manifest_path,
                project_root,
                readable=False,
            )
            findings.append(
                _finding(
                    "error",
                    "manifest-unreadable",
                    f"Manifest for {owner} is unreadable: {exc}",
                    integration=key,
                    path=manifest_path.relative_to(project_root).as_posix(),
                    suggestion=_manifest_suggestion(key, default_key),
                )
            )
            continue

        missing, modified, invalid, valid_files = _manifest_file_diagnostics(manifest)
        manifest_summaries[key] = _manifest_summary(
            manifest_path,
            project_root,
            readable=True,
            tracked_files=len(manifest.files),
            missing_files=missing,
            modified_files=modified,
            invalid_files=invalid,
        )

        for rel in valid_files:
            manifest_files_by_path.setdefault(rel, []).append(key)
        if invalid:
            findings.append(
                _finding(
                    "error",
                    "manifest-paths-invalid",
                    f"{len(invalid)} unsafe manifest path(s) are recorded for {owner}.",
                    integration=key,
                    path=manifest_path.relative_to(project_root).as_posix(),
                    suggestion=_manifest_suggestion(key, default_key),
                )
            )
        if missing:
            findings.append(
                _finding(
                    "error",
                    "managed-files-missing",
                    f"{len(missing)} managed file(s) are missing for {owner}.",
                    integration=key,
                    suggestion=_manifest_suggestion(key, default_key),
                )
            )
        if modified:
            findings.append(
                _finding(
                    "warning",
                    "managed-files-modified",
                    f"{len(modified)} managed file(s) were modified for {owner}.",
                    integration=key,
                    suggestion="Review the changes before running `specify integration upgrade --force`.",
                )
            )

    for rel, keys in sorted(manifest_files_by_path.items()):
        if len(keys) > 1:
            findings.append(
                _finding(
                    "warning",
                    "managed-file-collision",
                    f"Managed file '{rel}' is tracked by multiple integrations: {', '.join(sorted(keys))}.",
                    path=rel,
                    suggestion="Review the manifests before uninstalling or upgrading these integrations.",
                )
            )

    multi_install_safe = not (len(installed_keys) > 1 and unsafe)
    return _build_report(default_key, installed_keys, findings, manifest_summaries, multi_install_safe)


def _build_report(
    default_key: str | None,
    installed_keys: list[str],
    findings: list[dict[str, str]],
    manifests: dict[str, dict[str, Any]],
    multi_install_safe: bool,
) -> dict[str, Any]:
    missing_count = sum(len(item.get("missing_files", [])) for item in manifests.values())
    modified_count = sum(len(item.get("modified_files", [])) for item in manifests.values())
    invalid_count = sum(len(item.get("invalid_files", [])) for item in manifests.values())
    unchecked_count = sum(1 for item in manifests.values() if not item.get("readable", True))
    return {
        "status": _status(findings),
        "default_integration": default_key,
        "installed_integrations": installed_keys,
        "multi_install_safe": multi_install_safe,
        "shared_templates_target_alignment": default_key,
        "missing_managed_files": missing_count,
        "modified_managed_files": modified_count,
        "invalid_manifest_paths": invalid_count,
        "unchecked_manifests": unchecked_count,
        "manifests": manifests,
        "findings": findings,
    }
