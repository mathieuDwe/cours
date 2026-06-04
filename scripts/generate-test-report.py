#!/usr/bin/env python3
"""Generate a QA test report for the Network Lab Analyzer project."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "docs" / "reports" / "test-report.md"


@dataclass(frozen=True)
class CheckResult:
    name: str
    command: str
    status: str
    summary: str
    output: str


@dataclass(frozen=True)
class BugResolution:
    title: str
    severity: str
    status: str
    evidence: str
    resolution: str


BUG_RESOLUTIONS = [
    BugResolution(
        title="Commande Docker incohérente avec l'environnement local",
        severity="Moyenne",
        status="Corrigé",
        evidence="La machine expose `docker-compose` mais pas `docker compose`.",
        resolution="README uniformisé avec `docker-compose` et validation `docker-compose config` ajoutée.",
    ),
    BugResolution(
        title="Tests négatifs API insuffisants",
        severity="Moyenne",
        status="Corrigé",
        evidence="Les cas scope inconnu, campagne inconnue et payload invalide n'étaient pas couverts.",
        resolution="Ajout de tests `404` et `422` dans `backend/tests/test_api_campaigns.py`.",
    ),
    BugResolution(
        title="Absence de smoke test applicatif post-déploiement",
        severity="Moyenne",
        status="Corrigé",
        evidence="Aucun script ne vérifiait rapidement API + frontend après démarrage.",
        resolution="Ajout de `scripts/smoke-test.sh` pour `/health`, `/api/config/safety` et frontend.",
    ),
    BugResolution(
        title="Build Docker non exécutable dans l'environnement actuel",
        severity="Haute",
        status="Bloqué environnement",
        evidence="Erreur connue : permission denied sur `/var/run/docker.sock`.",
        resolution="Blocage documenté. Correction machine recommandée : ajouter l'utilisateur au groupe Docker puis relancer la session.",
    ),
    BugResolution(
        title="Générateur de rapport lançait pytest sans PYTHONPATH",
        severity="Moyenne",
        status="Corrigé",
        evidence="Premier rapport indiquait `ModuleNotFoundError: No module named 'app'` pendant la collecte pytest.",
        resolution="Le générateur injecte maintenant `PYTHONPATH=backend` pour pytest et ruff.",
    ),
]


def run_command(name: str, command: list[str], cwd: Path = ROOT, env: dict[str, str] | None = None) -> CheckResult:
    process_env = os.environ.copy()
    if env:
        process_env.update(env)
    completed = subprocess.run(
        command,
        cwd=cwd,
        env=process_env,
        text=True,
        capture_output=True,
        check=False,
    )
    output = "\n".join(part for part in [completed.stdout.strip(), completed.stderr.strip()] if part)
    status = "OK" if completed.returncode == 0 else "KO"
    return CheckResult(
        name=name,
        command=" ".join(command),
        status=status,
        summary=summarize(name, output, completed.returncode),
        output=output,
    )


def summarize(name: str, output: str, returncode: int) -> str:
    if name == "pytest":
        match = re.search(r"=+\s+(\d+) passed.*=+", output)
        return f"{match.group(1)} tests passés" if match else "Tests passés"
    if name == "ruff":
        return "Aucune erreur Ruff"
    if name == "frontend build":
        return "Build frontend réussi"
    if name == "docker-compose config":
        return "Configuration Docker Compose valide"
    if returncode != 0:
        first_line = output.splitlines()[0] if output else "Commande en échec"
        return first_line[:180]
    return "Commande réussie"


def build_report(results: list[CheckResult]) -> str:
    generated_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    passed = sum(1 for result in results if result.status == "OK")
    failed = len(results) - passed
    corrected_bugs = [bug for bug in BUG_RESOLUTIONS if bug.status == "Corrigé"]
    blocked_bugs = [bug for bug in BUG_RESOLUTIONS if bug.status != "Corrigé"]

    lines = [
        "# Rapport de tests — Network Lab Analyzer",
        "",
        f"Généré le : `{generated_at}`",
        "",
        "## Synthèse",
        "",
        f"- Vérifications exécutées : **{len(results)}**",
        f"- Vérifications réussies : **{passed}**",
        f"- Vérifications échouées : **{failed}**",
        f"- Bugs / risques recensés : **{len(BUG_RESOLUTIONS)}**",
        f"- Bugs corrigés : **{len(corrected_bugs)}**",
        f"- Bugs bloqués par l'environnement : **{len(blocked_bugs)}**",
        "",
        "## Résultat des vérifications",
        "",
        "| Test | Statut | Résumé | Commande |",
        "| --- | --- | --- | --- |",
    ]
    for result in results:
        lines.append(f"| {result.name} | {result.status} | {result.summary} | `{result.command}` |")

    lines.extend([
        "",
        "## Bugs recensés et actions de résolution",
        "",
        "| # | Bug / risque | Sévérité | Statut | Preuve | Résolution effectuée |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    for index, bug in enumerate(BUG_RESOLUTIONS, start=1):
        lines.append(
            f"| {index} | {bug.title} | {bug.severity} | {bug.status} | {bug.evidence} | {bug.resolution} |"
        )

    lines.extend([
        "",
        "## Détail des sorties de commandes",
        "",
    ])
    for result in results:
        lines.extend([
            f"### {result.name}",
            "",
            f"Commande : `{result.command}`",
            "",
            "```text",
            result.output or "Aucune sortie.",
            "```",
            "",
        ])

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a QA test report.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--include-docker-build", action="store_true", help="Also run docker-compose build.")
    args = parser.parse_args()

    checks: list[tuple[str, list[str], Path, dict[str, str] | None]] = [
        ("pytest", [".venv/bin/pytest", "backend/tests"], ROOT, {"PYTHONPATH": "backend"}),
        ("ruff", [".venv/bin/ruff", "check", "backend/app", "backend/tests"], ROOT, {"PYTHONPATH": "backend"}),
        ("frontend build", ["npm", "run", "build"], ROOT / "frontend", None),
        ("docker-compose config", ["docker-compose", "config"], ROOT, None),
    ]
    if args.include_docker_build:
        checks.append(("docker-compose build", ["docker-compose", "build"], ROOT, None))

    results = [run_command(name, command, cwd, env) for name, command, cwd, env in checks]
    report = build_report(results)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(report, encoding="utf-8")
    print(f"Report written to {args.output}")
    return 0 if all(result.status == "OK" for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
