"""Asynchrone DNS- und Subdomain-Enumeration."""

from __future__ import annotations

import asyncio
import html
import ipaddress
import json
import re
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

import aiohttp
import dns.asyncresolver
import dns.exception
import dns.name
import dns.query
import dns.rdatatype
import dns.resolver
import dns.reversename
import dns.zone

USER_AGENT = "ARGUS-2.0/2.0 (Cyber Sentinel's DNS & Subdomain Recon Scanner)"
MAX_RECORDS = 20_000
MAX_CT_HOSTS = 5_000
MAX_RECURSION_CANDIDATES = 20_000
MAX_PERMUTATIONS = 1_200

_COMMON_SRV = [
    "_sip._tcp", "_sip._udp", "_xmpp-client._tcp", "_xmpp-server._tcp",
    "_imaps._tcp", "_submission._tcp", "_autodiscover._tcp", "_carddavs._tcp",
    "_caldavs._tcp", "_ldaps._tcp", "_ftp._tcp", "_ssh._tcp", "_https._tcp",
    "_matrix-fed._tcp", "_minecraft._tcp", "_kerberos._tcp", "_ldap._tcp",
]

_PERMUTATION_PREFIXES = [
    "dev", "staging", "stage", "test", "prod", "api", "admin", "uat",
    "beta", "internal", "old", "new", "vpn", "m",
]
_PERMUTATION_SUFFIXES = [
    "dev", "staging", "test", "prod", "api", "admin", "backup", "old", "new", "2",
]

_DOMAIN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9_.-])"
)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_LABEL_VALID = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class ScanControl:
    """Thread-sichere Steuerung für Pause und Abbruch."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._pause = threading.Event()

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    @property
    def paused(self) -> bool:
        return self._pause.is_set() and not self.stopped

    def stop(self) -> None:
        self._stop.set()
        self._pause.clear()

    def set_paused(self, value: bool) -> None:
        if self.stopped:
            return
        if value:
            self._pause.set()
        else:
            self._pause.clear()

    def toggle_pause(self) -> bool:
        self.set_paused(not self._pause.is_set())
        return self.paused

    async def checkpoint(self) -> bool:
        while self._pause.is_set() and not self._stop.is_set():
            await asyncio.sleep(0.08)
        return not self._stop.is_set()


@dataclass
class ScanSettings:
    """Alle Parameter eines Scans."""

    host: str
    base: str
    record_types: list[str]
    wordlist: list[str]
    nameservers: list[str] = field(default_factory=list)
    custom_names: list[str] = field(default_factory=list)
    timeout: float = 4.0
    retries: int = 1
    concurrency: int = 150
    rate_limit: int = 0
    service_discovery: bool = True
    dkim_selectors: list[str] = field(default_factory=list)
    axfr: bool = False
    wildcard_check: bool = True
    wildcard_filter: bool = True
    ct_logs: bool = True
    ct_timeout: float = 10.0
    recursion_depth: int = 0
    permutations: bool = False
    http_probe: bool = True
    http_schemes: list[str] = field(default_factory=lambda: ["https", "http"])
    http_ports: list[int] = field(default_factory=list)
    http_timeout: float = 5.0
    http_verify: bool = False
    follow_redirects: bool = True
    probe_concurrency: int = 40

    def __post_init__(self) -> None:
        self.timeout = max(0.5, min(60.0, float(self.timeout)))
        self.ct_timeout = max(3.0, min(120.0, float(self.ct_timeout)))
        self.http_timeout = max(1.0, min(60.0, float(self.http_timeout)))
        self.retries = max(0, min(5, int(self.retries)))
        self.concurrency = max(1, min(1000, int(self.concurrency)))
        self.probe_concurrency = max(1, min(300, int(self.probe_concurrency)))
        self.rate_limit = max(0, int(self.rate_limit))
        self.recursion_depth = max(0, min(2, int(self.recursion_depth)))
        self.record_types = [item.upper() for item in self.record_types]
        self.dkim_selectors = list(dict.fromkeys(self.dkim_selectors))


@dataclass
class ScanResult:
    """Vollständiges Scan-Ergebnis für Export und Oberfläche."""

    target: str
    base: str
    started_at: str
    duration: float
    subdomains: list[dict]
    records: list[dict]
    stats: dict
    wildcard: dict
    nameservers: list[str]
    wordlist_size: int
    stopped: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "base": self.base,
            "started_at": self.started_at,
            "duration_seconds": round(self.duration, 2),
            "subdomains": self.subdomains,
            "records": self.records,
            "stats": self.stats,
            "wildcard": self.wildcard,
            "nameservers": self.nameservers,
            "wordlist_size": self.wordlist_size,
            "stopped": self.stopped,
        }

    def summary(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "base": self.base,
            "started_at": self.started_at,
            "duration": round(self.duration, 2),
            "subdomains": len(self.subdomains),
            "records": len(self.records),
            "live": int(self.stats.get("live", 0)),
            "filtered": int(self.stats.get("filtered", 0)),
            "errors": int(self.stats.get("errors", 0)),
            "checks": int(self.stats.get("checks", 0)),
            "wildcard": self.wildcard,
            "nameservers": self.nameservers,
            "wordlist_size": self.wordlist_size,
            "stopped": self.stopped,
        }


class _RateLimiter:
    """Einfacher Token-Takt für DNS-Abfragen."""

    def __init__(self, rate: int) -> None:
        self.interval = 1.0 / float(rate) if rate > 0 else 0.0
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        if self.interval <= 0:
            return
        loop = asyncio.get_running_loop()
        async with self._lock:
            now = loop.time()
            if self._next < now:
                self._next = now
            delay = self._next - now
            self._next += self.interval
        if delay > 0:
            await asyncio.sleep(delay)


class ScanEngine:
    """Führt einen vollständigen Scan durch und meldet Ereignisse."""

    def __init__(
        self,
        settings: ScanSettings,
        control: ScanControl,
        emit: Callable[[str, Any], None],
    ) -> None:
        self.cfg = settings
        self.control = control
        self._emit = emit

        self.phase = "Vorbereitung"
        self.stats = {"resolved": 0, "filtered": 0, "errors": 0, "live": 0, "checks": 0}
        self.records: list[dict] = []
        self._record_keys: set[tuple[str, str, str]] = set()
        self.subdomains: dict[str, dict] = OrderedDict()
        self._extra_hosts: OrderedDict[str, str] = OrderedDict()
        self._seen_hosts: set[str] = set()
        self._probe_tasks: set[asyncio.Task] = set()
        self._wildcard_ips: set[str] = set()
        self._wildcard_cnames: set[str] = set()
        self._wildcard_found = False
        self._dnssec_notice = False
        self._session: aiohttp.ClientSession | None = None
        self._actual_ns: list[str] = []
        self._started_monotonic = 0.0
        self._started_at = ""
        self._expected = 0
        self._done = 0
        self._last_progress = 0.0
        self._current = ""

        self.resolver = dns.asyncresolver.Resolver(configure=False)
        self._sem = asyncio.Semaphore(self.cfg.concurrency)
        self._probe_sem = asyncio.Semaphore(self.cfg.probe_concurrency)
        self._limiter = _RateLimiter(self.cfg.rate_limit)

    # ------------------------------------------------------------------
    # Ablauf
    # ------------------------------------------------------------------

    async def run(self) -> ScanResult:
        self._started_monotonic = time.monotonic()
        self._started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        await self._setup_resolver()
        self._emit(
            "started",
            {
                "host": self.cfg.host,
                "base": self.cfg.base,
                "nameservers": self._actual_ns,
                "wordlist_size": len(self.cfg.wordlist),
            },
        )
        self._log("info", f"Scan für {self.cfg.host} (Basis: {self.cfg.base}) gestartet.")
        self._log(
            "info",
            f"Nameserver: {', '.join(self._actual_ns) or 'System'} · "
            f"{self.cfg.concurrency} parallel · Timeout {self.cfg.timeout:g}s.",
        )

        ct_task: asyncio.Task | None = None
        try:
            if self.cfg.ct_logs:
                ct_task = asyncio.create_task(self._fetch_ct())
            try:
                await self._scan_records()
            except Exception as exc:
                self._log("error", f"DNS-Record-Scan fehlgeschlagen: {exc}")

            if not self.control.stopped:
                await self._scan_subdomains()

            if ct_task is not None:
                if not ct_task.done():
                    self.phase = "CT-Logs"
                    self._emit_progress(force=True)
                await self._await_ct(ct_task)
                if not self.control.stopped:
                    await self._scan_leftovers()
            await self._wait_for_probes()
        finally:
            await self._close_session()

        duration = time.monotonic() - self._started_monotonic
        self._end_progress()
        wildcard = {
            "found": self._wildcard_found,
            "addresses": sorted(self._wildcard_ips, key=self._ip_sort_key),
            "cnames": sorted(self._wildcard_cnames),
            "filtered": int(self.stats["filtered"]),
        }
        result = ScanResult(
            target=self.cfg.host,
            base=self.cfg.base,
            started_at=self._started_at,
            duration=duration,
            subdomains=list(self.subdomains.values()),
            records=list(self.records),
            stats={**self.stats, "checks": self._done},
            wildcard=wildcard,
            nameservers=self._actual_ns,
            wordlist_size=len(self.cfg.wordlist),
            stopped=self.control.stopped,
        )

        if self.control.stopped:
            self._log(
                "warn",
                f"Scan abgebrochen nach {duration:.1f}s · "
                f"{_fmt_count(len(self.subdomains), 'Subdomain', 'Subdomains')} · "
                f"{_fmt_count(len(self.records), 'Record', 'Records')}.",
            )
        else:
            self._log(
                "ok",
                f"Fertig in {duration:.1f}s · "
                f"{_fmt_count(len(self.subdomains), 'Subdomain', 'Subdomains')} · "
                f"{_fmt_count(self.stats['live'], 'Host', 'Hosts')} mit HTTP-Antwort · "
                f"{_fmt_count(len(self.records), 'Record', 'Records')}.",
            )
        return result

    async def _setup_resolver(self) -> None:
        servers = list(self.cfg.nameservers)
        if not servers:
            servers = _system_nameservers()
        if not servers:
            raise RuntimeError("Kein DNS-Nameserver gefunden. Bitte einen Resolver wählen.")
        self._actual_ns = servers
        self.resolver.nameservers = servers
        self.resolver.timeout = self.cfg.timeout
        self.resolver.lifetime = self.cfg.timeout
        self.resolver.rotate = len(servers) > 1
        self.resolver.retry_servfail = False
        try:
            self.resolver.cache = dns.resolver.LRUCache(max_size=50_000)
        except Exception:
            pass
        # Keine Suchdomänen anhängen.
        try:
            self.resolver.use_search_by_default = False
            self.resolver.search = []
            self.resolver.domain = dns.name.root
        except Exception:
            pass

    # ------------------------------------------------------------------
    # DNS-Records
    # ------------------------------------------------------------------

    async def _scan_records(self) -> None:
        if self.control.stopped:
            return
        self.phase = "DNS-Records"
        self._log("info", "Frage DNS-Records ab …")

        queries: list[tuple[str, str]] = []
        for rtype in self.cfg.record_types:
            if rtype == "PTR":
                continue
            queries.append((self.cfg.base, rtype))
        # Die Hostadresse aus der URL mit allen gewählten Typen prüfen.
        if self.cfg.host != self.cfg.base:
            for rtype in self.cfg.record_types:
                if rtype == "PTR":
                    continue
                queries.append((self.cfg.host, rtype))

        unique: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for item in queries:
            if item not in seen:
                seen.add(item)
                unique.append(item)

        async def query_job(name: str, rtype: str) -> None:
            try:
                answer = await self._resolve(name, rtype)
                if answer is not None:
                    self._ingest_answer(name, rtype, answer)
            finally:
                self._complete()

        self._plan(len(unique))
        await asyncio.gather(*(query_job(name, rtype) for name, rtype in unique))

        await self._reverse_lookups()
        if self.cfg.service_discovery:
            await self._service_records()
        if self.cfg.axfr:
            await self._axfr_attempt()

    def _ingest_answer(
        self,
        query_name: str,
        rtype: str,
        answer: Any,
        display_name: str | None = None,
    ) -> list[dict]:
        rrset = getattr(answer, "rrset", None)
        if rrset is None:
            return []
        rtype = rtype.upper()
        ttl = int(getattr(rrset, "ttl", 0) or 0)
        name = (display_name or str(query_name)).rstrip(".")
        added: list[dict] = []
        for rdata in rrset:
            value = self._format_rdata(rtype, rdata)
            if not value:
                continue
            key = (rtype, name, value)
            if key in self._record_keys:
                continue
            if len(self.records) >= MAX_RECORDS:
                return added
            self._record_keys.add(key)
            record = {"type": rtype, "name": name, "ttl": ttl, "value": value}
            self.records.append(record)
            added.append(record)
            self._emit("record", record)
            self._discover_from_rdata(rtype, rdata)
        return added

    def _format_rdata(self, rtype: str, rdata: Any) -> str:
        rtype = rtype.upper()
        try:
            if rtype in ("A", "AAAA"):
                return str(rdata.address)
            if rtype == "MX":
                exchange = rdata.exchange.to_text(omit_final_dot=True)
                return f"{rdata.preference} {exchange}"
            if rtype in ("NS", "CNAME", "PTR"):
                return rdata.target.to_text(omit_final_dot=True)
            if rtype == "TXT":
                chunks = getattr(rdata, "strings", None)
                if chunks:
                    raw = b"".join(bytes(chunk) for chunk in chunks)
                    text = raw.decode("utf-8", "replace")
                else:
                    text = str(rdata)
                text = text.replace("\r", " ").replace("\n", " ").strip()
                return text or '""'
            if rtype == "SOA":
                return (
                    f"{rdata.mname.to_text(omit_final_dot=True)} "
                    f"{rdata.rname.to_text(omit_final_dot=True)} · "
                    f"serial={rdata.serial} refresh={rdata.refresh} retry={rdata.retry} "
                    f"expire={rdata.expire} minimum={rdata.minimum}"
                )
            if rtype == "CAA":
                tag = rdata.tag.decode("utf-8", "replace") if isinstance(rdata.tag, bytes) else str(rdata.tag)
                value = (
                    rdata.value.decode("utf-8", "replace")
                    if isinstance(rdata.value, bytes)
                    else str(rdata.value)
                )
                return f'{rdata.flags} {tag} "{value}"'
            if rtype == "SRV":
                return (
                    f"{rdata.priority} {rdata.weight} {rdata.port} "
                    f"{rdata.target.to_text(omit_final_dot=True)}"
                )
            if rtype == "DS":
                digest = rdata.digest.hex() if isinstance(rdata.digest, bytes) else str(rdata.digest)
                return f"{rdata.key_tag} {rdata.algorithm} {rdata.digest_type} {digest}"
            if rtype == "DNSKEY":
                return rdata.to_text().replace("\n", " ")
            return rdata.to_text()
        except Exception:
            try:
                return rdata.to_text()
            except Exception:
                return ""

    def _discover_from_rdata(self, rtype: str, rdata: Any) -> None:
        try:
            if rtype in ("NS", "CNAME", "PTR"):
                self._register_extra(str(rdata.target), "Record")
            elif rtype == "MX":
                self._register_extra(str(rdata.exchange), "Record")
            elif rtype == "SRV":
                self._register_extra(str(rdata.target), "Record")
            elif rtype == "TXT":
                value = self._format_rdata("TXT", rdata)
                for token in _DOMAIN_TOKEN_RE.findall(value):
                    self._register_extra(token, "TXT")
        except Exception:
            pass

    async def _reverse_lookups(self) -> None:
        if "PTR" not in self.cfg.record_types or self.control.stopped:
            return
        ips: list[str] = []
        for record in self.records:
            if record["type"] in ("A", "AAAA") and record["value"] not in ips:
                ips.append(record["value"])
        for ip in ips[:12]:
            if self.control.stopped:
                return
            try:
                reverse = dns.reversename.from_address(ip).to_text()
            except Exception:
                continue
            answer = await self._tracked_query(reverse, "PTR")
            if answer is not None:
                self._ingest_answer(reverse, "PTR", answer, display_name=ip)

    async def _service_records(self) -> None:
        if self.control.stopped:
            return
        self.phase = "Service-Records"
        queries: list[tuple[str, str]] = []
        if "TXT" in self.cfg.record_types:
            for name in ("_dmarc", "_mta-sts", "_bimi", "_smtp._tls"):
                queries.append((f"{name}.{self.cfg.base}", "TXT"))
            for selector in self.cfg.dkim_selectors[:30]:
                queries.append((f"{selector}._domainkey.{self.cfg.base}", "TXT"))
        if "SRV" in self.cfg.record_types:
            for service in _COMMON_SRV:
                queries.append((f"{service}.{self.cfg.base}", "SRV"))
        if not queries:
            return
        self._log("info", f"Prüfe {len(queries)} Service- und E-Mail-Records …")

        async def job(name: str, rtype: str) -> None:
            answer = await self._tracked_query(name, rtype)
            if answer is not None:
                self._ingest_answer(name, rtype, answer)

        await asyncio.gather(*(job(name, rtype) for name, rtype in queries))

    async def _axfr_attempt(self) -> None:
        if self.control.stopped:
            return
        self.phase = "AXFR"
        self._log("info", "Prüfe Zonentransfer (AXFR) – nur bei eigener Domain zulässig.")
        ns_answer = await self._tracked_query(self.cfg.base, "NS")
        if ns_answer is None or getattr(ns_answer, "rrset", None) is None:
            self._log("warn", "AXFR: keine Nameserver gefunden.")
            return
        targets: list[str] = []
        for rdata in ns_answer.rrset:
            targets.append(str(rdata.target).rstrip("."))
        success = 0
        for ns_host in targets[:3]:
            if self.control.stopped:
                return
            a_answer = await self._tracked_query(ns_host, "A")
            ips: list[str] = []
            if a_answer is not None and getattr(a_answer, "rrset", None) is not None:
                for rdata in a_answer.rrset:
                    try:
                        ips.append(str(rdata.address))
                    except Exception:
                        pass
            for ip in ips[:1]:
                self._plan(1)
                try:
                    zone = await asyncio.wait_for(
                        asyncio.to_thread(_axfr_zone, ip, self.cfg.base), timeout=28
                    )
                except Exception:
                    continue
                finally:
                    self._complete()
                if zone is not None:
                    success += 1
                    self._ingest_zone(zone, ns_host)
                    break
        if success:
            self._log("ok", f"AXFR erfolgreich über {success} Nameserver.")
        else:
            self._log("info", "AXFR wurde von allen Servern abgelehnt (üblich).")

    def _ingest_zone(self, zone: Any, server: str) -> None:
        count = 0
        for name, ttl, rdata in zone.iterate_rdatas():
            if count >= MAX_RECORDS:
                break
            try:
                qname = name.to_text(omit_final_dot=True)
                rtype = dns.rdatatype.to_text(rdata.rdtype)
                value = self._format_rdata(rtype, rdata)
                key = (rtype, qname, value)
                if not value or key in self._record_keys:
                    continue
                self._record_keys.add(key)
                record = {"type": rtype, "name": qname, "ttl": int(ttl), "value": value}
                self.records.append(record)
                self._emit("record", record)
                self._discover_from_rdata(rtype, rdata)
                if qname != self.cfg.base and qname.endswith("." + self.cfg.base):
                    self._register_extra(qname, "AXFR")
                count += 1
            except Exception:
                continue
        self._log("ok", f"AXFR: {count} Records vom Nameserver {server} übernommen.")

    # ------------------------------------------------------------------
    # Certificate Transparency
    # ------------------------------------------------------------------

    async def _fetch_ct(self) -> None:
        if self.control.stopped:
            return
        self.phase = "CT-Logs"
        self._plan(1)
        self._log("info", "Frage Certificate Transparency Logs (crt.sh) ab …")
        try:
            session = await self._get_session()
            timeout = aiohttp.ClientTimeout(total=self.cfg.ct_timeout)
            params = {"q": f"%.{self.cfg.base}", "output": "json"}
            async with session.get(
                "https://crt.sh/",
                params=params,
                timeout=timeout,
                headers={"Accept": "application/json"},
            ) as response:
                if response.status != 200:
                    self._log("warn", f"CT-Logs nicht erreichbar (HTTP {response.status}).")
                    return
                raw = await response.content.read(10_000_001)
            if len(raw) > 10_000_000:
                self._log("warn", "CT-Antwort war zu groß und wurde gekürzt.")
                raw = raw[:10_000_000]
            data = json.loads(raw.decode("utf-8", "replace"))
            if not isinstance(data, list):
                self._log("warn", "CT-Logs lieferten ein unerwartetes Format.")
                return
            names: set[str] = set()
            for entry in data:
                if not isinstance(entry, dict):
                    continue
                for value in str(entry.get("name_value", "")).splitlines():
                    host = value.strip().lower().strip(".")
                    if host.startswith("*."):
                        host = host[2:]
                    if (
                        host
                        and host != self.cfg.base
                        and host.endswith("." + self.cfg.base)
                        and len(host) <= 253
                        and " " not in host
                    ):
                        names.add(host)
            for host in sorted(names)[:MAX_CT_HOSTS]:
                self._register_extra(host, "CT-Log")
            if names:
                extra = f" (auf {MAX_CT_HOSTS} begrenzt)" if len(names) > MAX_CT_HOSTS else ""
                self._log("ok", f"CT-Logs: {len(names)} Namen gefunden{extra}.")
            else:
                self._log("info", "CT-Logs: keine zusätzlichen Namen gefunden.")
        except asyncio.TimeoutError:
            self._log("warn", f"CT-Logs: Zeitüberschreitung nach {self.cfg.ct_timeout:g}s.")
        except (aiohttp.ClientError, OSError) as exc:
            self._log("warn", f"CT-Logs nicht erreichbar: {exc}")
        except (ValueError, json.JSONDecodeError):
            self._log("warn", "CT-Logs lieferten keine gültige JSON-Antwort.")
        except Exception as exc:
            self._log("warn", f"CT-Logs übersprungen: {exc}")
        finally:
            self._complete()

    # ------------------------------------------------------------------
    # Subdomains
    # ------------------------------------------------------------------

    async def _scan_subdomains(self) -> None:
        if self.control.stopped:
            return
        self.phase = "Kandidaten"
        seeds: OrderedDict[str, str] = OrderedDict()
        if self.cfg.host not in (self.cfg.base, ""):
            seeds[self.cfg.host] = "Ziel"
        for host, source in self._extra_hosts.items():
            seeds.setdefault(host, source)
        for entry in self.cfg.wordlist:
            candidate = self._entry_to_host(entry)
            if candidate:
                seeds.setdefault(candidate, "Wordlist")
        for entry in self.cfg.custom_names:
            candidate = self._entry_to_host(entry)
            if candidate:
                seeds.setdefault(candidate, "Eingabe")
        seeds.pop(self.cfg.base, None)

        if self.cfg.wildcard_filter:
            self.cfg.wildcard_check = True
        await self._detect_wildcard()

        self._log("info", f"{_fmt_number(len(seeds))} Subdomain-Kandidaten werden geprüft …")
        await self._scan_hosts(seeds)

        if self.cfg.permutations and not self.control.stopped:
            permutations = self._build_permutations()
            if permutations:
                self._log(
                    "info",
                    f"Prüfe {_fmt_number(len(permutations))} Permutationen gefundener Namen …",
                )
                await self._scan_hosts(permutations)

        if self.cfg.recursion_depth > 0 and not self.control.stopped:
            await self._run_recursion()

        if not self.control.stopped:
            await self._scan_leftovers()

    async def _scan_leftovers(self) -> None:
        leftovers: OrderedDict[str, str] = OrderedDict()
        for host, source in self._extra_hosts.items():
            if host != self.cfg.base and host not in self._seen_hosts:
                leftovers[host] = source
        if leftovers:
            self._log("info", f"Prüfe {_fmt_number(len(leftovers))} nachträglich gefundene Hosts …")
            await self._scan_hosts(leftovers)

    async def _await_ct(self, task: asyncio.Task) -> None:
        while not task.done():
            if self.control.stopped:
                task.cancel()
                break
            await asyncio.sleep(0.12)
        try:
            await task
        except asyncio.CancelledError:
            self._log("info", "CT-Log-Abfrage abgebrochen.")
        except Exception as exc:
            self._log("warn", f"CT-Logs übersprungen: {exc}")

    def _entry_to_host(self, entry: str) -> str | None:
        text = entry.strip().lower().strip(".")
        if not text or text.startswith("#") or "*" in text:
            return None
        if text == self.cfg.base or text.endswith("." + self.cfg.base):
            host = text
        else:
            host = f"{text}.{self.cfg.base}"
        return host if _valid_hostname(host) else None

    async def _detect_wildcard(self) -> None:
        if not (self.cfg.wildcard_check or self.cfg.wildcard_filter) or self.control.stopped:
            return
        self.phase = "Wildcard-Check"
        probe_name = f"csrecon-{secrets.token_hex(4)}.{self.cfg.base}"
        self._plan(3)
        try:
            answers = await asyncio.gather(
                self._resolve(probe_name, "A"),
                self._resolve(probe_name, "AAAA"),
                self._resolve(probe_name, "CNAME"),
            )
        finally:
            for _ in range(3):
                self._complete()
        ips: set[str] = set()
        cnames: set[str] = set()
        for rtype, answer in zip(("A", "AAAA", "CNAME"), answers):
            rrset = getattr(answer, "rrset", None)
            if rrset is None:
                continue
            for rdata in rrset:
                if rtype in ("A", "AAAA"):
                    try:
                        ips.add(str(rdata.address))
                    except Exception:
                        pass
                else:
                    try:
                        cnames.add(str(rdata.target).rstrip("."))
                    except Exception:
                        pass
        if ips or cnames:
            self._wildcard_found = True
            self._wildcard_ips = ips
            self._wildcard_cnames = cnames
            parts = sorted(ips, key=self._ip_sort_key) + sorted(cnames)
            self._log(
                "warn",
                "Wildcard-DNS erkannt: *."
                + self.cfg.base
                + " → "
                + (", ".join(parts[:4]) or "unbekannt")
                + (" · Treffer werden gefiltert." if self.cfg.wildcard_filter else " · Treffer werden markiert."),
            )

    def _is_wildcard_hit(self, ips: list[str], cnames: list[str]) -> bool:
        if not self._wildcard_found:
            return False
        if cnames and self._wildcard_cnames and set(cnames).issubset(self._wildcard_cnames):
            return True
        if ips and self._wildcard_ips and set(ips).issubset(self._wildcard_ips):
            return True
        return False

    async def _scan_hosts(self, candidates: dict[str, str]) -> None:
        pending = [(host, source) for host, source in candidates.items() if host not in self._seen_hosts]
        if not pending:
            return
        self.phase = "Subdomains"
        self._plan(len(pending))
        queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue()
        for item in pending:
            queue.put_nowait(item)

        async def worker() -> None:
            while True:
                if self.control.stopped:
                    return
                try:
                    host, source = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                try:
                    await self._check_host(host, source)
                finally:
                    self._complete()
                    queue.task_done()

        worker_count = min(self.cfg.concurrency, max(1, len(pending)))
        await asyncio.gather(*(asyncio.create_task(worker()) for _ in range(worker_count)))

    async def _check_host(self, host: str, source: str) -> None:
        if host in self._seen_hosts or host in ("", self.cfg.base) or not _valid_hostname(host):
            return
        self._seen_hosts.add(host)
        if not await self.control.checkpoint():
            return
        self._current = host
        self._emit_progress(current=host)

        a_answer, aaaa_answer = await asyncio.gather(
            self._resolve(host, "A"),
            self._resolve(host, "AAAA"),
        )
        if not await self.control.checkpoint():
            return
        ips4 = self._answer_addresses(a_answer, "A")
        ips6 = self._answer_addresses(aaaa_answer, "AAAA")
        if not ips4 and not ips6:
            return

        ttl = 0
        for answer in (a_answer, aaaa_answer):
            rrset = getattr(answer, "rrset", None)
            if rrset is not None:
                ttl = int(getattr(rrset, "ttl", 0) or ttl)
                break

        cnames = self._answer_targets(await self._resolve(host, "CNAME"))
        for cname in cnames:
            self._register_extra(cname, "CNAME")

        wildcard = self._is_wildcard_hit(ips4 + ips6, cnames)
        if wildcard and self.cfg.wildcard_filter:
            self.stats["filtered"] += 1
            self._emit_progress()
            return

        result = {
            "host": host,
            "ipv4": sorted(ips4, key=self._ip_sort_key),
            "ipv6": sorted(ips6, key=self._ip_sort_key),
            "cname": cnames,
            "ttl": ttl,
            "wildcard": wildcard,
            "source": source,
            "http": None,
        }
        self.subdomains[host] = result
        self.stats["resolved"] += 1
        self._emit("subdomain", result)
        if self.cfg.http_probe:
            self._start_probe(host)

    def _answer_addresses(self, answer: Any, rtype: str) -> list[str]:
        rrset = getattr(answer, "rrset", None)
        if rrset is None:
            return []
        values: list[str] = []
        for rdata in rrset:
            try:
                if rtype == "A":
                    values.append(str(rdata.address))
                else:
                    values.append(str(rdata.address))
            except Exception:
                pass
        return list(dict.fromkeys(values))

    def _answer_targets(self, answer: Any) -> list[str]:
        rrset = getattr(answer, "rrset", None)
        if rrset is None:
            return []
        values: list[str] = []
        for rdata in rrset:
            try:
                values.append(str(rdata.target).rstrip("."))
            except Exception:
                pass
        return list(dict.fromkeys(values))

    def _build_permutations(self) -> OrderedDict[str, str]:
        labels: set[str] = set()
        suffix = "." + self.cfg.base
        for host in self.subdomains:
            if not host.endswith(suffix):
                continue
            relative = host[: -len(suffix)]
            if relative and "." not in relative:
                labels.add(relative)
        result: OrderedDict[str, str] = OrderedDict()
        for label in sorted(labels):
            for prefix in _PERMUTATION_PREFIXES:
                result.setdefault(f"{prefix}-{label}.{self.cfg.base}", "Permutation")
                if prefix in ("dev", "test", "api", "admin"):
                    result.setdefault(f"{label}-{prefix}.{self.cfg.base}", "Permutation")
            for suffix_word in _PERMUTATION_SUFFIXES:
                result.setdefault(f"{label}-{suffix_word}.{self.cfg.base}", "Permutation")
            if len(result) >= MAX_PERMUTATIONS:
                break
        return OrderedDict(
            (host, source) for host, source in result.items() if host not in self._seen_hosts
        )

    async def _run_recursion(self) -> None:
        if not self.cfg.wordlist:
            return
        labels = [entry for entry in self.cfg.wordlist if "." not in entry]
        if not labels:
            return
        self._log(
            "info",
            f"Rekursion über {self.cfg.recursion_depth} Ebene(n), höchstens "
            f"{_fmt_number(MAX_RECURSION_CANDIDATES)} zusätzliche Kandidaten.",
        )
        parents = list(self.subdomains.keys())
        created_total = 0
        for level in range(1, self.cfg.recursion_depth + 1):
            if self.control.stopped or not parents:
                return
            new: OrderedDict[str, str] = OrderedDict()
            for parent in parents:
                for label in labels:
                    host = f"{label}.{parent}"
                    if len(host) > 253 or host in self._seen_hosts or host in new:
                        continue
                    new[host] = "Rekursion"
                    if len(new) + created_total >= MAX_RECURSION_CANDIDATES:
                        break
                if len(new) + created_total >= MAX_RECURSION_CANDIDATES:
                    break
            if not new:
                return
            before = set(self.subdomains)
            self._log("info", f"Rekursion Ebene {level}: {_fmt_number(len(new))} Kandidaten …")
            await self._scan_hosts(new)
            created_total += len(new)
            parents = [host for host in self.subdomains if host not in before]
            if len(new) + created_total >= MAX_RECURSION_CANDIDATES:
                self._log("warn", "Rekursionslimit erreicht – weitere Ebenen werden begrenzt.")
                return

    # ------------------------------------------------------------------
    # HTTP-Prüfung
    # ------------------------------------------------------------------

    def _start_probe(self, host: str) -> None:
        if self.control.stopped:
            return
        self._plan(1)
        task = asyncio.create_task(self._probe_and_emit(host))
        self._probe_tasks.add(task)
        task.add_done_callback(self._probe_tasks.discard)

    async def _probe_and_emit(self, host: str) -> None:
        http: dict[str, Any] | None = None
        try:
            if not self.control.stopped:
                http = await self._http_probe(host)
        except asyncio.CancelledError:
            raise
        except Exception:
            http = None
        finally:
            self._complete()
        if http:
            self.stats["live"] += 1
            if host in self.subdomains:
                self.subdomains[host]["http"] = http
            self._emit("probe", {"host": host, "http": http})

    def _probe_attempts(self) -> list[tuple[str, int | None]]:
        schemes = [scheme for scheme in self.cfg.http_schemes if scheme in ("http", "https")]
        if not schemes:
            schemes = ["https", "http"]
        attempts: list[tuple[str, int | None]] = []
        seen: set[tuple[str, int | None]] = set()
        for scheme in schemes:
            key: tuple[str, int | None] = (scheme, None)
            attempts.append(key)
            seen.add(key)
        for port in self.cfg.http_ports:
            for scheme in schemes:
                effective = port
                if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
                    continue
                key = (scheme, effective)
                if key not in seen:
                    seen.add(key)
                    attempts.append(key)
        return attempts[:8]

    async def _http_probe(self, host: str) -> dict[str, Any] | None:
        async with self._probe_sem:
            session = await self._get_session()
            for scheme, port in self._probe_attempts():
                if self.control.stopped:
                    return None
                if not await self.control.checkpoint():
                    return None
                url = f"{scheme}://{host}" + (f":{port}" if port else "") + "/"
                request_kwargs: dict[str, Any] = {
                    "allow_redirects": self.cfg.follow_redirects,
                    "max_redirects": 5,
                    "timeout": aiohttp.ClientTimeout(total=self.cfg.http_timeout),
                }
                if not self.cfg.http_verify:
                    request_kwargs["ssl"] = False
                try:
                    async with session.get(url, **request_kwargs) as response:
                        body = b""
                        try:
                            body = await response.content.read(32_768)
                        except Exception:
                            pass
                        encoding = None
                        try:
                            encoding = response.get_encoding()
                        except Exception:
                            encoding = None
                        text = body.decode(encoding or "utf-8", "replace") if body else ""
                        title = ""
                        match = _TITLE_RE.search(text)
                        if match:
                            title = html.unescape(_TAG_RE.sub(" ", match.group(1)))
                            title = _WS_RE.sub(" ", title).strip()[:160]
                        data = {
                            "status": int(response.status),
                            "url": str(response.url),
                            "server": (response.headers.get("Server") or "")[:120],
                            "title": title,
                            "content_type": (response.headers.get("Content-Type") or "")[:100],
                        }
                        return data
                except asyncio.TimeoutError:
                    continue
                except (aiohttp.ClientError, OSError, ValueError):
                    continue
                except Exception:
                    continue
        return None

    async def _wait_for_probes(self) -> None:
        if not self._probe_tasks:
            return
        self.phase = "HTTP-Prüfung"
        self._emit_progress(force=True)
        while self._probe_tasks:
            tasks = list(self._probe_tasks)
            await asyncio.gather(*tasks, return_exceptions=True)
            if self.control.stopped:
                return

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            connector = aiohttp.TCPConnector(
                limit=max(20, self.cfg.probe_concurrency * 2),
                limit_per_host=8,
                ttl_dns_cache=120,
            )
            timeout = aiohttp.ClientTimeout(total=max(self.cfg.ct_timeout, self.cfg.http_timeout) + 5)
            self._session = aiohttp.ClientSession(
                connector=connector,
                timeout=timeout,
                headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
            )
        return self._session

    async def _close_session(self) -> None:
        if self._session is not None and not self._session.closed:
            try:
                await self._session.close()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # DNS-Abfrage
    # ------------------------------------------------------------------

    async def _resolve(self, name: str, rtype: str) -> Any | None:
        if not await self.control.checkpoint():
            return None
        await self._limiter.wait()
        async with self._sem:
            for attempt in range(self.cfg.retries + 1):
                if not await self.control.checkpoint():
                    return None
                try:
                    return await self.resolver.resolve(
                        name,
                        rtype,
                        lifetime=self.cfg.timeout,
                        search=False,
                    )
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoMetaqueries):
                    return None
                except dns.resolver.NoNameservers as exc:
                    text = str(exc)
                    if rtype.upper() in ("DS", "DNSKEY") and "NOTIMP" in text.upper():
                        if not self._dnssec_notice:
                            self._dnssec_notice = True
                            self._log(
                                "info",
                                "Der Resolver beantwortet DS/DNSKEY nicht (NOTIMP). "
                                "DNSSEC-Typen werden intern übersprungen.",
                            )
                        return None
                    if attempt >= self.cfg.retries:
                        self._note_error(f"Nameserver-Fehler bei {name} ({rtype}): {exc}")
                        return None
                except dns.exception.Timeout:
                    if attempt >= self.cfg.retries:
                        self._note_error(f"Zeitüberschreitung bei {name} ({rtype}).")
                        return None
                    await asyncio.sleep(0.25 * (attempt + 1))
                except (dns.exception.DNSException, OSError, ValueError) as exc:
                    if attempt >= self.cfg.retries:
                        self._note_error(f"DNS-Fehler bei {name} ({rtype}): {exc}")
                        return None
                    await asyncio.sleep(0.2)
        return None

    async def _tracked_query(self, name: str, rtype: str) -> Any | None:
        self._plan(1)
        try:
            return await self._resolve(name, rtype)
        finally:
            self._complete()

    def _note_error(self, message: str) -> None:
        self.stats["errors"] += 1
        if self.stats["errors"] <= 4:
            self._log("warn", message)

    # ------------------------------------------------------------------
    # Helfer
    # ------------------------------------------------------------------

    def _register_extra(self, host: str, source: str) -> None:
        value = host.strip().strip(".").lower()
        if not value or value == self.cfg.base or "*" in value:
            return
        if not value.endswith("." + self.cfg.base):
            return
        if not _valid_hostname(value):
            return
        if value in self._seen_hosts or value in self.subdomains:
            return
        self._extra_hosts.setdefault(value, source)

    def _ip_sort_key(self, value: str) -> tuple[int, Any]:
        try:
            address = ipaddress.ip_address(value)
            return (address.version, int(address))
        except ValueError:
            return (9, value)

    def _plan(self, count: int = 1) -> None:
        self._expected += max(0, int(count))

    def _complete(self) -> None:
        self._done += 1
        self.stats["checks"] = self._done
        self._emit_progress()

    def _end_progress(self) -> None:
        self.phase = "Abgeschlossen" if not self.control.stopped else "Abgebrochen"
        self._emit_progress(force=True)

    def _emit_progress(self, current: str | None = None, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_progress < 0.12:
            return
        self._last_progress = now
        if current is not None:
            self._current = current
        total = max(self._expected, self._done, 1)
        self._emit(
            "progress",
            {
                "done": self._done,
                "total": total,
                "phase": self.phase,
                "current": self._current,
                "stats": dict(self.stats),
                "records": len(self.records),
                "subdomains": len(self.subdomains),
            },
        )

    def _log(self, level: str, message: str) -> None:
        self._emit("log", {"level": level, "message": message})


# ---------------------------------------------------------------------------
# Modul-Helfer
# ---------------------------------------------------------------------------


def _system_nameservers() -> list[str]:
    try:
        resolver = dns.resolver.Resolver(configure=True)
        servers = [str(item) for item in resolver.nameservers]
        if servers:
            return servers
    except Exception:
        pass
    try:
        servers = [str(item) for item in dns.resolver.get_default_resolver().nameservers]
        return servers
    except Exception:
        return []


def _axfr_zone(ip: str, base: str) -> Any:
    transfer = dns.query.xfr(ip, base, timeout=8, lifetime=20)
    return dns.zone.from_xfr(transfer, relativize=False)


def _fmt_number(value: int) -> str:
    return f"{value:,}".replace(",", ".")


def _fmt_count(value: int, singular: str, plural: str) -> str:
    return f"{_fmt_number(value)} {singular if value == 1 else plural}"


def _valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    return all(_LABEL_VALID.match(label) for label in labels)
