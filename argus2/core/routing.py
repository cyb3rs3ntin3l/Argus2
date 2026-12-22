"""Dynamic routing: decide which module checks which discovered service."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from .models import Service
from .service_intel import (
    AUTH_HANDLER_LABELS,
    auth_handler_for,
    github_package_for,
    is_banner_eligible,
    is_exploit_searchable,
    is_web_service,
    nvd_cpe_candidates,
)
from .config import MODULE_ORDER


@dataclass
class NvdRoute:
    service: Service
    cpes: List[str]


@dataclass
class AuthRoute:
    service: Service
    handler: str

    @property
    def label(self) -> str:
        return f"{AUTH_HANDLER_LABELS.get(self.handler, self.handler)} · {self.service.key.upper()}"


@dataclass
class RoutingPlan:
    enabled_modules: List[str] = field(default_factory=list)
    nvd_routes: List[NvdRoute] = field(default_factory=list)
    github_services: List[Service] = field(default_factory=list)
    exploitdb_services: List[Service] = field(default_factory=list)
    heuristic_services: List[Service] = field(default_factory=list)
    web_services: List[Service] = field(default_factory=list)
    auth_routes: List[AuthRoute] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled_modules": list(self.enabled_modules),
            "nvd": [
                {"service": route.service.label, "cpes": list(route.cpes)}
                for route in self.nvd_routes
            ],
            "github_direct": [s.label for s in self.github_services],
            "exploitdb": [s.label for s in self.exploitdb_services],
            "heuristics_services": [s.label for s in self.heuristic_services],
            "web_services": [s.label for s in self.web_services],
            "auth": [
                {"service": route.service.label, "handler": route.handler}
                for route in self.auth_routes
            ],
            "notes": list(self.notes),
        }


def build_routing_plan(services: List[Service], modules: Dict[str, bool]) -> RoutingPlan:
    """Analyse discovered ports/services and route each enabled module.

    Disabled modules receive no targets. The plan is exposed to the GUI and
    exported in the report so the routing decisions stay transparent.
    """
    plan = RoutingPlan(enabled_modules=[key for key in MODULE_ORDER if modules.get(key)])

    if not services:
        plan.notes.append("Keine offenen Dienste gefunden – keine Prüfziele für Module.")
        return plan

    if modules.get("nvd"):
        skipped_without_cpe = 0
        for service in services:
            cpes = nvd_cpe_candidates(service)
            if cpes:
                plan.nvd_routes.append(NvdRoute(service=service, cpes=cpes))
            else:
                skipped_without_cpe += 1
        if plan.nvd_routes:
            total_cpes = sum(len(route.cpes) for route in plan.nvd_routes)
            plan.notes.append(
                f"→ NVD: {len(plan.nvd_routes)} Dienst(e) mit {total_cpes} CPE(s) für CVE-Abgleich."
            )
        else:
            plan.notes.append("→ NVD: keine Dienste mit konkreter CPE/Version – Modul übersprungen.")
        if skipped_without_cpe:
            plan.notes.append(
                f"→ NVD: {skipped_without_cpe} Dienst(e) ohne verwertbare CPE/Version übersprungen."
            )

    if modules.get("github"):
        for service in services:
            if github_package_for(service):
                plan.github_services.append(service)
        count = len(plan.github_services)
        if count:
            plan.notes.append(f"→ GitHub Advisory: {count} Paket(e) für direkten Paket+Versions-Abgleich.")
        else:
            plan.notes.append(
                "→ GitHub Advisory: kein direktes Paket-Mapping; CVE-Verknüpfung über NVD-Funde wird geprüft."
            )

    if modules.get("exploitdb"):
        plan.exploitdb_services = [s for s in services if is_exploit_searchable(s)]
        if plan.exploitdb_services:
            plan.notes.append(f"→ Exploit-DB: {len(plan.exploitdb_services)} Dienst(e) für Exploit-Abgleich.")
        else:
            plan.notes.append("→ Exploit-DB: keine durchsuchbaren Dienste – Modul übersprungen.")

    if modules.get("heuristics"):
        plan.heuristic_services = [s for s in services if is_banner_eligible(s) or is_web_service(s)]
        plan.web_services = [s for s in services if is_web_service(s)]
        plan.auth_routes = []
        for service in services:
            handler = auth_handler_for(service)
            if handler:
                plan.auth_routes.append(AuthRoute(service=service, handler=handler))
        if plan.web_services:
            plan.notes.append(
                f"→ Heuristik: {len(plan.web_services)} Web-Dienst(e) für Header-, TLS- und Cookie-Analyse."
            )
        if len(plan.heuristic_services) > len(plan.web_services):
            plan.notes.append(
                f"→ Banner-Analyse: {len(plan.heuristic_services) - len(plan.web_services)} weitere(r) Dienst(e)."
            )
        if plan.auth_routes:
            labels = ", ".join(route.label for route in plan.auth_routes)
            plan.notes.append(f"→ Authentifizierung: {labels}.")
        else:
            plan.notes.append("→ Authentifizierung: keine passenden Dienste (SSH/FTP/Telnet/HTTP) gefunden.")
    return plan
