#!/usr/bin/env python3
"""Recursive LDAP/OpenLDAP/Active Directory enumeration with LDIF output."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import getpass
import os
import random
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

import ldap3


__version__ = "1.0.0"
UTC = dt.timezone.utc
DISCOVERY_FILTER = "(objectClass=*)"
FULL_ATTRIBUTES = [ldap3.ALL_ATTRIBUTES, ldap3.ALL_OPERATIONAL_ATTRIBUTES]
DISCOVERY_ATTRIBUTES = ["objectClass"]
PAGED_CONTROL = "1.2.840.113556.1.4.319"
LIMIT_RESULT_CODES = {4, 11}
UNSUPPORTED_PAGING_CODES = {12}
PERMANENT_FILTER_CODES = {16, 17, 18, 19, 20, 21, 34}
NAMING_ATTRIBUTES = ("cn", "uid", "sAMAccountName", "name", "ou", "o", "dc")
ASCII_PREFIXES = tuple(chr(i) for i in range(32, 127))
FILTER_PARTS = {
    "users": (
        "(objectCategory=person)",
        "(objectClass=person)",
        "(objectClass=inetOrgPerson)",
        "(objectClass=organizationalPerson)",
        "(objectClass=posixAccount)",
    ),
    "computers": (
        "(objectCategory=computer)",
        "(objectClass=computer)",
        "(objectClass=device)",
    ),
    "groups": (
        "(objectCategory=group)",
        "(objectClass=group)",
        "(objectClass=groupOfNames)",
        "(objectClass=groupOfUniqueNames)",
        "(objectClass=groupOfEntries)",
    ),
    "ous": ("(objectClass=organizationalUnit)",),
    "containers": (
        "(objectClass=container)",
        "(objectClass=organizationalUnit)",
        "(objectClass=domain)",
        "(objectClass=domainDNS)",
    ),
}


class CrawlError(Exception):
    """Base error for collection failures."""


class SearchFailed(CrawlError):
    def __init__(self, message: str, code: Optional[int] = None):
        super().__init__(message)
        self.code = code


class LimitExceeded(SearchFailed):
    pass


class UnsupportedPaging(SearchFailed):
    pass


class ReferralFound(SearchFailed):
    pass


class AuthenticationFailed(CrawlError):
    pass


def utc_now() -> dt.datetime:
    return dt.datetime.now(tz=UTC)


def iso_now() -> str:
    return utc_now().isoformat(timespec="seconds").replace("+00:00", "Z")


def canonical_dn(value: Any) -> str:
    # Preserve case: some directories permit case-distinct RDN values. Exact keys
    # may produce duplicates, but cannot silently merge separate entries.
    return str(value or "").strip()


def text_values(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        result = []
        for item in value:
            result.extend(text_values(item))
        return result
    if isinstance(value, bytes):
        return [value.decode("utf-8", "replace")]
    return [str(value)]


def or_filter(parts: Iterable[str]) -> str:
    values = list(parts)
    if not values:
        return DISCOVERY_FILTER
    if len(values) == 1:
        return values[0]
    return "(|" + "".join(values) + ")"


def and_filter(*parts: str) -> str:
    values = [part for part in parts if part]
    if not values:
        return DISCOVERY_FILTER
    return "(&" + "".join(values) + ")"


def not_filter(part: str) -> str:
    return "(!" + part + ")"


def escape_filter_value(value: str) -> str:
    replacements = {
        "\\": "\\5c",
        "*": "\\2a",
        "(": "\\28",
        ")": "\\29",
        "\x00": "\\00",
    }
    return "".join(replacements.get(char, char) for char in value)


def prefix_filter(attribute: str, prefix: str) -> str:
    return f"({attribute}={escape_filter_value(prefix)}*)"


def build_output_filter(only: Optional[list[str]], custom: Optional[str]) -> str:
    if custom:
        return custom
    if not only or "all" in only:
        return DISCOVERY_FILTER
    parts: list[str] = []
    for name in only:
        parts.extend(FILTER_PARTS[name])
    return or_filter(parts)


def ldif_scalar(value: Any) -> tuple[str, bool]:
    """Return a string and whether it must be base64 encoded for LDIF."""
    if value is None:
        return "", False
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii"), True
    if isinstance(value, bool):
        return ("TRUE" if value else "FALSE"), False
    if isinstance(value, (dt.datetime, dt.date)):
        return value.isoformat(), False
    if not isinstance(value, str):
        value = str(value)
    if value == "":
        return "", False
    try:
        value.encode("ascii")
    except UnicodeEncodeError:
        return base64.b64encode(value.encode("utf-8")).decode("ascii"), True
    if (
        value[0] in " :<"
        or value[-1] == " "
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        return base64.b64encode(value.encode("utf-8")).decode("ascii"), True
    return value, False


def ldif_line(name: str, value: Any) -> str:
    rendered, encoded = ldif_scalar(value)
    return f"{name}{'::' if encoded else ':'} {rendered}"


def entry_lines(entry: dict[str, Any]) -> list[str]:
    attributes = entry.get("attributes") or {}
    lines = [ldif_line("dn", entry.get("dn", ""))]
    for name in sorted(attributes, key=str.casefold):
        value = attributes[name]
        if isinstance(value, (list, tuple, set)):
            values = list(value)
        else:
            values = [value]
        if not values:
            values = [""]
        for item in values:
            lines.append(ldif_line(name, item))
    return lines


class Logger:
    def __init__(self, quiet: bool = False, verbose: bool = False):
        self.quiet = quiet
        self.verbose_enabled = verbose
        self.lock = threading.Lock()

    def info(self, message: str) -> None:
        if not self.quiet:
            with self.lock:
                print(f"[+] {message}", flush=True)

    def debug(self, message: str) -> None:
        if self.verbose_enabled and not self.quiet:
            with self.lock:
                print(f"[d] {message}", flush=True)

    def warning(self, message: str) -> None:
        with self.lock:
            print(f"[!] {message}", file=sys.stderr, flush=True)

    def error(self, message: str) -> None:
        with self.lock:
            print(f"[x] {message}", file=sys.stderr, flush=True)


@dataclass
class Stats:
    queries: int = 0
    splits: int = 0
    failures: list[str] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def query(self) -> None:
        with self.lock:
            self.queries += 1

    def split(self) -> None:
        with self.lock:
            self.splits += 1

    def fail(self, message: str) -> None:
        with self.lock:
            self.failures.append(message)


@dataclass
class CrawlConfig:
    page_size: int
    workers: int
    delay: float
    jitter: float
    shuffle: bool
    timeout: int
    retries: int
    max_split_depth: int
    max_prefix_depth: int
    stealth: bool
    deref_aliases: bool
    follow_referrals: bool


class OutputWriter:
    def __init__(self, directory: Path, prefix: str, started: dt.datetime, metadata: dict[str, Any]):
        self.directory = directory
        self.directory.mkdir(parents=True, exist_ok=True)
        stamp = started.strftime("%Y%m%dT%H%M%SZ")
        base = self.directory / f"{prefix}-{stamp}"
        self.txt_path = self._unique_path(base.with_suffix(".txt"))
        self.ldif_path = self._unique_path(base.with_suffix(".ldif"))
        self.txt = self.txt_path.open("x", encoding="utf-8", newline="\n")
        self.ldif = self.ldif_path.open("x", encoding="utf-8", newline="\n")
        os.chmod(self.txt_path, 0o600)
        os.chmod(self.ldif_path, 0o600)
        self.seen: set[str] = set()
        self.entries = 0
        self.lock = threading.Lock()
        header = [
            "# ldap-auto-enum v" + __version__,
            "# started-at: " + started.isoformat(timespec="seconds").replace("+00:00", "Z"),
        ]
        header.extend(f"# {key}: {value}" for key, value in metadata.items())
        header.append("#")
        self.ldif.write("version: 1\n\n")
        for stream in (self.txt, self.ldif):
            for line in header:
                stream.write(line + "\n")
            stream.write("\n")
            stream.flush()

    @staticmethod
    def _unique_path(path: Path) -> Path:
        if not path.exists():
            return path
        counter = 1
        while True:
            candidate = path.with_name(f"{path.stem}-{counter:02d}{path.suffix}")
            if not candidate.exists():
                return candidate
            counter += 1

    def write_entries(self, entries: Iterable[dict[str, Any]]) -> int:
        written = 0
        for entry in entries:
            dn = entry.get("dn", "")
            key = canonical_dn(dn)
            with self.lock:
                if key in self.seen:
                    continue
                self.seen.add(key)
                self.entries += 1
                written += 1
                timestamp = "# retrieved-at: " + iso_now()
                for stream in (self.txt, self.ldif):
                    stream.write(timestamp + "\n")
                    for line in entry_lines(entry):
                        stream.write(line + "\n")
                    stream.write("\n")
                    stream.flush()
        return written

    def note(self, message: str) -> None:
        with self.lock:
            line = f"# note: {iso_now()}: {message}\n"
            self.txt.write(line)
            self.ldif.write(line)
            self.txt.flush()
            self.ldif.flush()

    def close(self, complete: bool, stats: Stats) -> None:
        with self.lock:
            footer = [
                "# finished-at: " + iso_now(),
                f"# entries-written: {self.entries}",
                f"# queries: {stats.queries}",
                f"# splits: {stats.splits}",
                f"# failures: {len(stats.failures)}",
                f"# complete: {str(complete).lower()}",
            ]
            for stream in (self.txt, self.ldif):
                for line in footer:
                    stream.write(line + "\n")
                stream.close()


class Throttle:
    def __init__(self, delay: float, jitter: float):
        self.delay = delay
        self.jitter = jitter
        self.random = random.SystemRandom()
        self.lock = threading.Lock()

    def wait(self) -> None:
        if self.delay <= 0:
            return
        fraction = self.jitter / 100.0
        low = max(0.0, self.delay * (1.0 - fraction))
        high = self.delay * (1.0 + fraction)
        with self.lock:
            duration = self.random.uniform(low, high)
        time.sleep(duration)

    def backoff(self, attempt: int) -> None:
        if attempt <= 0:
            return
        with self.lock:
            duration = self.random.uniform(0.1, 0.5) * (2 ** min(attempt, 5))
        time.sleep(duration)


class SearchClient:
    def __init__(self, connection: Any, config: CrawlConfig, stats: Stats, logger: Logger):
        self.connection = connection
        self.config = config
        self.stats = stats
        self.logger = logger
        self.throttle = Throttle(config.delay, config.jitter)

    def search(
        self,
        base: str,
        search_filter: str,
        scope: str,
        attributes: list[str],
    ) -> list[dict[str, Any]]:
        if self.config.page_size > 0:
            try:
                return self._paged_search(base, search_filter, scope, attributes)
            except UnsupportedPaging:
                self.logger.debug("Server rejected paged results; retrying without paging")
        return self._request(base, search_filter, scope, attributes, None, None)

    def _paged_search(
        self,
        base: str,
        search_filter: str,
        scope: str,
        attributes: list[str],
    ) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        cookie: Optional[bytes] = None
        seen_cookies: set[bytes] = set()
        while True:
            page = self._request(base, search_filter, scope, attributes, self.config.page_size, cookie)
            entries.extend(page)
            result = self.connection.result or {}
            controls = result.get("controls") or {}
            page_control = controls.get(PAGED_CONTROL) or {}
            value = page_control.get("value") or {}
            cookie = value.get("cookie") or b""
            if not cookie:
                break
            if cookie in seen_cookies:
                raise SearchFailed("Server repeated a paged-results cookie; aborting to prevent a loop")
            seen_cookies.add(cookie)
        return entries

    def _request(
        self,
        base: str,
        search_filter: str,
        scope: str,
        attributes: list[str],
        paged_size: Optional[int],
        paged_cookie: Optional[bytes],
    ) -> list[dict[str, Any]]:
        last_error: Optional[SearchFailed] = None
        for attempt in range(self.config.retries + 1):
            self.throttle.wait()
            self.stats.query()
            self.logger.debug(f"query base={base!r} scope={scope} filter={search_filter}")
            try:
                self.connection.search(
                    search_base=base,
                    search_filter=search_filter,
                    search_scope=scope,
                    dereference_aliases=(
                        ldap3.DEREF_ALWAYS if self.config.deref_aliases else ldap3.DEREF_NEVER
                    ),
                    attributes=attributes,
                    size_limit=0,
                    time_limit=0,
                    types_only=False,
                    paged_size=paged_size,
                    paged_criticality=False,
                    paged_cookie=paged_cookie,
                )
                result = self.connection.result or {}
                code = self._result_code(result)
                description = self._result_description(result)
                if code in LIMIT_RESULT_CODES or "size limit exceeded" in description.casefold():
                    raise LimitExceeded(f"Size/admin limit at {base}: {description or code}", code)
                if code in UNSUPPORTED_PAGING_CODES and paged_size is not None:
                    raise UnsupportedPaging(f"Paged results unsupported at {base}: {description}", code)
                if code != 0:
                    raise SearchFailed(f"LDAP search failed at {base}: {description or code}", code)
                entries: list[dict[str, Any]] = []
                referrals: list[str] = []
                for record in self.connection.response or []:
                    record_type = record.get("type", "searchResEntry")
                    if record_type == "searchResRef":
                        referrals.extend(
                            text_values(record.get("uri") or record.get("url") or record.get("referral"))
                        )
                    elif record_type == "searchResEntry":
                        entries.append(record)
                if referrals and not self.config.follow_referrals:
                    raise ReferralFound(
                        "Unfollowed referral(s) at " + base + ": " + ", ".join(sorted(set(referrals)))
                    )
                return entries
            except (LimitExceeded, UnsupportedPaging, ReferralFound):
                raise
            except SearchFailed as exc:
                last_error = exc
                if exc.code in PERMANENT_FILTER_CODES:
                    raise
            except Exception as exc:  # ldap3 network/schema exceptions vary by backend
                last_error = SearchFailed(f"LDAP transport/schema error at {base}: {exc}")
            if attempt < self.config.retries:
                self.throttle.backoff(attempt + 1)
        raise last_error or SearchFailed(f"LDAP search failed at {base}")

    @staticmethod
    def _result_code(result: dict[str, Any]) -> int:
        try:
            return int(result.get("result", 0))
        except (TypeError, ValueError):
            return -1

    @staticmethod
    def _result_description(result: dict[str, Any]) -> str:
        values = []
        for key in ("description", "message", "error"):
            value = result.get(key)
            if value:
                values.append(str(value))
        return "; ".join(values)


class RecursiveCrawler:
    def __init__(
        self,
        client: SearchClient,
        writer: OutputWriter,
        output_filter: str,
        config: CrawlConfig,
        stats: Stats,
        logger: Logger,
    ):
        self.client = client
        self.writer = writer
        self.output_filter = output_filter
        self.config = config
        self.stats = stats
        self.logger = logger
        self.completed: set[str] = set()
        self.active: set[str] = set()
        self.random = random.SystemRandom()

    def crawl(self, base: str, depth: int = 0) -> None:
        key = canonical_dn(base)
        if key in self.completed:
            return
        if key in self.active:
            raise CrawlError(f"Alias/referral cycle detected at {base}")
        if depth > self.config.max_split_depth:
            raise CrawlError(f"Maximum split depth reached at {base}")
        self.active.add(key)
        try:
            try:
                entries = self.client.search(base, self.output_filter, ldap3.SUBTREE, FULL_ATTRIBUTES)
                self.writer.write_entries(entries)
            except LimitExceeded:
                self.stats.split()
                self.logger.info(f"Splitting limited subtree: {base}")
                base_entries = self.client.search(base, self.output_filter, ldap3.BASE, FULL_ATTRIBUTES)
                self.writer.write_entries(base_entries)
                children = self._children(base)
                if self.config.shuffle:
                    self.random.shuffle(children)
                for child in children:
                    self.crawl(child, depth + 1)
            self.completed.add(key)
        finally:
            self.active.discard(key)

    def _children(self, base: str) -> list[str]:
        try:
            entries = self.client.search(base, DISCOVERY_FILTER, ldap3.LEVEL, DISCOVERY_ATTRIBUTES)
            return self._child_dns(entries)
        except LimitExceeded:
            self.logger.info(f"Splitting limited one-level enumeration: {base}")
            return self._partition_children(base)

    def _partition_children(self, base: str) -> list[str]:
        found: dict[str, dict[str, Any]] = {}
        last_error: Optional[SearchFailed] = None
        for attribute in NAMING_ATTRIBUTES:
            try:
                entries = self._partition_attribute(base, attribute, "", 0)
                for entry in entries:
                    found[canonical_dn(entry.get("dn"))] = entry
                missing_filter = and_filter(DISCOVERY_FILTER, not_filter(f"({attribute}=*)"))
                missing = self.client.search(base, missing_filter, ldap3.LEVEL, DISCOVERY_ATTRIBUTES)
                for entry in missing:
                    found[canonical_dn(entry.get("dn"))] = entry
                return self._child_dns(list(found.values()))
            except SearchFailed as exc:
                last_error = exc
                self.logger.debug(f"Partition attribute {attribute} failed at {base}: {exc}")
        raise last_error or LimitExceeded(f"Unable to partition children of {base}")

    def _partition_attribute(self, base: str, attribute: str, prefix: str, depth: int) -> list[dict[str, Any]]:
        if depth > self.config.max_prefix_depth:
            raise LimitExceeded(f"Maximum prefix depth reached for {attribute} at {base}")
        current_filter = and_filter(DISCOVERY_FILTER, prefix_filter(attribute, prefix))
        try:
            return self.client.search(base, current_filter, ldap3.LEVEL, DISCOVERY_ATTRIBUTES)
        except LimitExceeded:
            pass

        entries: list[dict[str, Any]] = []
        prefixes = list(ASCII_PREFIXES)
        if self.config.shuffle:
            self.random.shuffle(prefixes)
        for char in prefixes:
            entries.extend(self._partition_attribute(base, attribute, prefix + char, depth + 1))
        entries.extend(self._partition_non_ascii(base, attribute, prefix))
        return entries

    def _partition_non_ascii(self, base: str, attribute: str, prefix: str) -> list[dict[str, Any]]:
        # Cover exact-prefix values and values whose next character is outside
        # printable ASCII. Without the current prefix, deep non-ASCII values
        # and exact-prefix entries could be silently omitted.
        ascii_filters = or_filter(
            prefix_filter(attribute, prefix + char) for char in ASCII_PREFIXES
        )
        current_filter = and_filter(
            DISCOVERY_FILTER,
            prefix_filter(attribute, prefix),
            not_filter(ascii_filters),
        )
        return self.client.search(base, current_filter, ldap3.LEVEL, DISCOVERY_ATTRIBUTES)

    @staticmethod
    def _child_dns(entries: Iterable[dict[str, Any]]) -> list[str]:
        unique: dict[str, str] = {}
        for entry in entries:
            dn = str(entry.get("dn", ""))
            if dn:
                unique.setdefault(canonical_dn(dn), dn)
        return list(unique.values())


def build_connection(args: argparse.Namespace, password: Optional[str]) -> Any:
    parsed = urlsplit(args.url)
    if parsed.scheme not in {"ldap", "ldaps"} or not parsed.hostname:
        raise AuthenticationFailed("--url must be ldap://host[:port] or ldaps://host[:port]")
    use_ssl = parsed.scheme == "ldaps"
    if use_ssl and args.start_tls:
        raise AuthenticationFailed("--start-tls cannot be combined with an ldaps:// URL")
    port = args.port or parsed.port or (636 if use_ssl else 389)
    validate = ssl.CERT_NONE if args.no_tls_verify else ssl.CERT_REQUIRED
    tls = ldap3.Tls(
        validate=validate,
        ca_certs_file=args.ca_file,
        local_certificate_file=args.cert_file,
        local_private_key_file=args.key_file,
    )
    server = ldap3.Server(
        parsed.hostname,
        port=port,
        use_ssl=use_ssl,
        tls=tls,
        get_info=ldap3.NONE,
        connect_timeout=args.timeout,
    )
    authentication = args.auth
    user = None
    sasl_mechanism = None
    sasl_credentials = None
    if authentication == "anonymous":
        authentication = ldap3.ANONYMOUS
    elif authentication == "simple":
        authentication = ldap3.SIMPLE
        user = args.username
    elif authentication == "ntlm":
        authentication = ldap3.NTLM
        user = args.username
    elif authentication == "kerberos":
        try:
            import gssapi  # noqa: F401
        except ImportError as exc:
            raise AuthenticationFailed("Kerberos mode requires the gssapi package") from exc
        authentication = ldap3.SASL
        sasl_mechanism = ldap3.KERBEROS
        user = args.kerberos_principal
        if args.kerberos_target:
            sasl_credentials = (args.kerberos_target,)
        if args.kerberos_encrypt:
            raise AuthenticationFailed(
                "ldap3 2.9.1 supports Kerberos authentication but not SASL security layers; "
                "use ldaps:// or --start-tls instead of --kerberos-encrypt"
            )
    elif authentication == "external":
        authentication = ldap3.SASL
        sasl_mechanism = ldap3.EXTERNAL
        sasl_credentials = args.external_authzid
    else:
        raise AuthenticationFailed(f"Unsupported auth mode: {authentication}")

    connection = ldap3.Connection(
        server,
        user=user,
        password=password,
        authentication=authentication,
        sasl_mechanism=sasl_mechanism,
        sasl_credentials=sasl_credentials,
        auto_bind=ldap3.AUTO_BIND_NONE,
        auto_referrals=args.follow_referrals,
        read_only=True,
        raise_exceptions=False,
        client_strategy=ldap3.SYNC,
        receive_timeout=args.timeout,
    )
    if not connection.open():
        raise AuthenticationFailed(f"LDAP connection open failed: {connection.result}")
    if args.start_tls and not connection.start_tls():
        raise AuthenticationFailed(f"StartTLS failed: {connection.result}")
    if not connection.bind():
        raise AuthenticationFailed(f"LDAP bind failed: {connection.result}")
    return connection


def read_password(args: argparse.Namespace) -> Optional[str]:
    if args.password_file:
        return Path(args.password_file).read_text(encoding="utf-8").rstrip("\r\n")
    if args.password is not None:
        return args.password
    if args.auth in {"simple", "ntlm"}:
        return getpass.getpass(f"Password for {args.username}: ")
    return None


def validate_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    if args.auth in {"simple", "ntlm"} and not args.username:
        parser.error(f"--username is required for --auth {args.auth}")
    if args.auth == "external" and (not args.cert_file or not args.key_file):
        parser.error("--auth external requires --cert-file and --key-file")
    if args.auth == "external" and not args.url.startswith("ldaps://") and not args.start_tls:
        parser.error("--auth external requires ldaps:// or --start-tls")
    if args.kerberos_encrypt:
        parser.error("--kerberos-encrypt is unsupported by ldap3 2.9.1; use ldaps:// or --start-tls")
    parsed = urlsplit(args.url)
    if parsed.scheme not in {"ldap", "ldaps"} or not parsed.hostname:
        parser.error("--url must be ldap://host[:port] or ldaps://host[:port]")
    if parsed.username or parsed.password:
        parser.error("Do not put credentials in --url; use the authentication options")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        parser.error("--url must contain only scheme, host, and optional port")
    if not args.output_prefix or any(char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-" for char in args.output_prefix):
        parser.error("--output-prefix may contain only letters, digits, dots, underscores, and hyphens")
    if args.filter and args.only:
        parser.error("--filter cannot be combined with --only")
    if args.kerberos_ccache:
        os.environ["KRB5CCNAME"] = args.kerberos_ccache
    if args.delay < 0 or args.timeout <= 0 or args.retries < 0:
        parser.error("--delay must be >= 0, --timeout must be > 0, and --retries must be >= 0")
    if not 0 <= args.jitter <= 100:
        parser.error("--jitter must be between 0 and 100")
    if args.page_size < 0 or args.workers < 1:
        parser.error("--page-size must be >= 0 and --workers must be >= 1")
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.max_split_depth < 1 or args.max_prefix_depth < 1:
        parser.error("split and prefix depth values must be >= 1")


def apply_mode_defaults(args: argparse.Namespace) -> None:
    stealth = args.stealth
    defaults = {
        "page_size": 100 if stealth else 1000,
        "workers": 1 if stealth else 4,
        "delay": 2.0 if stealth else 0.0,
        "jitter": 50.0 if stealth else 0.0,
        "shuffle": stealth,
        "timeout": 20 if stealth else 10,
        "retries": 5 if stealth else 3,
    }
    for name, value in defaults.items():
        if getattr(args, name) is None:
            setattr(args, name, value)


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ldap-auto-enum",
        description=(
            "Recursively enumerate OpenLDAP and Active Directory from RootDSE namingContexts. "
            "Paged searches are attempted first; total server limits trigger automatic subtree, "
            "one-level, and naming-prefix splits. TXT and Apache Directory Studio-compatible "
            "LDIF are written with UTC timestamps."
        ),
        epilog=(
            "Examples:\n"
            "  Anonymous, all naming contexts:\n"
            "    python3 ldap_auto_enum.py --url ldap://192.168.253.240\n\n"
            "  Simple bind over LDAPS:\n"
            "    python3 ldap_auto_enum.py --url ldaps://dc01.example.local --auth simple \\\n"
            "      --username 'cn=jdoe,cn=Users,dc=example,dc=local'\n\n"
            "  NTLM with pass-the-hash:\n"
            "    python3 ldap_auto_enum.py --url ldaps://dc01.example.local --auth ntlm \\\n"
            "      --username 'EXAMPLE\\jdoe' --password 'LMHASH:NTHASH'\n\n"
            "  Quieter run (slower, serialized, jittered):\n"
            "    python3 ldap_auto_enum.py --url ldaps://dc01.example.local --auth simple \\\n"
            "      --username 'EXAMPLE\\jdoe' --stealth\n\n"
            "Stealth reduces request rate and deterministic ordering; it cannot guarantee evasion. "
            "Server logs, SACLs, identity products, and honeytokens can still record every query."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--url", required=True, help="Target ldap:// or ldaps:// URL, optionally with port. Required to locate the server; use ldaps in stealth to protect traffic contents, though server-side logging still applies.")
    parser.add_argument("--port", type=int, help="Override the URL port. Normally omit this; port 389 is used for ldap and 636 for ldaps. In stealth, keep the service's native port to avoid connection anomalies.")
    parser.add_argument("--start-tls", action="store_true", help="Upgrade ldap:// to StartTLS before binding. Recommended for credentials and stealth when supported; invalid with ldaps://.")
    parser.add_argument("--ca-file", help="CA bundle used to validate the LDAP/LDAPS certificate. Recommended in production and stealth instead of disabling validation.")
    parser.add_argument("--no-tls-verify", action="store_true", help="Disable certificate verification for lab/self-signed services. This is insecure and not a stealth feature; prefer --ca-file when possible.")
    parser.add_argument("--cert-file", help="Client PEM certificate. Required for --auth external; optionally used for mutual TLS in other modes.")
    parser.add_argument("--key-file", help="Client PEM private key for --cert-file. Required for --auth external.")

    parser.add_argument("--auth", choices=["anonymous", "simple", "ntlm", "kerberos", "external"], default="anonymous", help="Authentication mechanism. anonymous needs no credentials; simple takes a DN/UPN; ntlm takes DOMAIN\\user and password/hash; kerberos takes a ccache; external takes a client certificate. Stealth does not change the bind identity.")
    parser.add_argument("--username", help="Username for simple or NTLM bind: full DN/UPN for simple, DOMAIN\\user for NTLM. Required for those modes.")
    secrets = parser.add_mutually_exclusive_group()
    secrets.add_argument("--password", help="Password for simple/NTLM, or LM:NT hash for NTLM. If omitted, a secure prompt is used. Command-line secrets may appear in process lists/history; --password-file is safer for automation.")
    secrets.add_argument("--password-file", help="Read simple/NTLM password or LM:NT hash from a file. Preferred over --password for automation; use restrictive permissions and remove it when finished.")
    parser.add_argument("--kerberos-principal", help="Optional Kerberos client principal for --auth kerberos. Normally omit and use the principal in the current credential cache.")
    parser.add_argument("--kerberos-ccache", help="Kerberos credential-cache path exported as KRB5CCNAME. Required only when the default cache is not suitable.")
    parser.add_argument("--kerberos-target", help="Optional LDAP service hostname used to build the Kerberos service ticket. Set when connecting by IP or round-robin DNS; avoid unnecessary DNS changes in stealth.")
    parser.add_argument("--kerberos-encrypt", action="store_true", help="Request SASL encryption after Kerberos bind. Not supported by ldap3 2.9.1; validation fails rather than downgrading silently. Use ldaps:// or --start-tls instead.")
    parser.add_argument("--external-authzid", help="Optional authorization identity for SASL EXTERNAL. Usually leave empty so the certificate identity is used.")

    parser.add_argument("--base", action="append", help="Restrict collection to this base DN instead of every RootDSE namingContext; repeat for multiple bases. Narrowing reduces traffic in stealth but intentionally excludes other contexts.")
    parser.add_argument("--extra-base", action="append", help="Add a DN to the discovered namingContext list without excluding discovered contexts. Useful for partitions not advertised by RootDSE.")
    parser.add_argument("--include-config", action="store_true", help="Also query cn=config, which is commonly outside namingContexts. Requires appropriate privileges; failures are reported and make the run incomplete.")
    parser.add_argument("--follow-referrals", action="store_true", help="Follow LDAP referrals automatically. Default off to avoid unexpected additional servers and credential forwarding; enable only for trusted environments.")
    parser.add_argument("--deref-aliases", action="store_true", help="Dereference aliases while searching. Default off to reduce loops and duplicate queries; cycle/dedupe protection remains enabled when selected.")
    parser.add_argument("--only", action="append", choices=["all", *FILTER_PARTS.keys()], help="Limit output object types: users, computers, groups, ous, or containers; repeat for combinations. Discovery still traverses containers so restricted output does not break recursion. Default: all.")
    parser.add_argument("--filter", help="Custom RFC4515 output filter, for example '(objectClass=person)'. Overrides the default all-object filter and cannot be combined with --only.")

    parser.add_argument("--stealth", action="store_true", help="Use quieter defaults: workers=1, page-size=100, delay=2s, jitter=50%%, shuffled query order, timeout=20s, retries=5. Does not guarantee evasion and never skips objects or attributes.")
    parser.add_argument("--workers", type=int, help="Concurrent naming-context workers, each with its own connection. Normal default: 4; stealth default: 1 to avoid bursts.")
    parser.add_argument("--page-size", type=int, help="Entries per paged request; 0 disables paging and relies on recursive splitting. Normal default: 1000; stealth default: 100 for smaller responses, at the cost of more queries.")
    parser.add_argument("--delay", type=float, help="Base delay in seconds before every LDAP request. Normal default: 0; stealth default: 2. Increase in stealth to reduce query rate; completeness is unchanged but runtime increases.")
    parser.add_argument("--jitter", type=float, help="Random delay variation percentage from 0 to 100. Normal default: 0; stealth default: 50 to avoid fixed timing signatures.")
    shuffle_group = parser.add_mutually_exclusive_group()
    shuffle_group.add_argument("--shuffle", dest="shuffle", action="store_true", default=None, help="Shuffle naming-context, child, and prefix query order. Enabled by default in stealth; disable for deterministic output and debugging.")
    shuffle_group.add_argument("--no-shuffle", dest="shuffle", action="store_false", help="Preserve deterministic directory order. Default in normal mode; stealth enables --shuffle unless explicitly overridden.")
    parser.add_argument("--timeout", type=int, help="Socket connect/receive timeout in seconds. Normal default: 10; stealth default: 20 to tolerate slower servers without failing data collection.")
    parser.add_argument("--retries", type=int, help="Retries for transient search/transport errors; permanent filter errors are not retried. Normal default: 3; stealth default: 5 with randomized exponential backoff.")
    parser.add_argument("--max-split-depth", type=int, default=128, help="Maximum DN levels processed while splitting limited subtrees. Default 128 prevents pathological recursion; reaching it marks output incomplete rather than dropping data silently.")
    parser.add_argument("--max-prefix-depth", type=int, default=64, help="Maximum characters used for last-resort naming-prefix splits. Default 64; exceeding it marks output incomplete instead of looping forever.")

    parser.add_argument("--output-dir", type=Path, default=Path("ldap-auto-enum-results"), help="Directory for timestamped TXT and LDIF results. Default: ./ldap-auto-enum-results. Protect outputs because they can contain password hashes/secrets.")
    parser.add_argument("--output-prefix", default="ldap-auto-enum", help="Result filename prefix before the UTC timestamp. Default: ldap-auto-enum. Use engagement-specific names to avoid mixing evidence.")
    parser.add_argument("--quiet", action="store_true", help="Suppress informational console messages; warnings/errors remain. Does not affect network traffic, completeness, or output files.")
    parser.add_argument("--verbose", action="store_true", help="Log each query and fallback decision for troubleshooting. This is local output only and is normally disabled in stealth to reduce local logs.")
    return parser


def naming_contexts_from_root(entries: list[dict[str, Any]]) -> list[str]:
    contexts: list[str] = []
    for entry in entries:
        attributes = entry.get("attributes") or {}
        for key, value in attributes.items():
            if key.casefold() == "namingcontexts":
                contexts.extend(text_values(value))
    return contexts


def run(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    apply_mode_defaults(args)
    validate_args(args, parser)
    password = read_password(args)
    output_filter = build_output_filter(args.only, args.filter)
    config = CrawlConfig(
        page_size=args.page_size,
        workers=args.workers,
        delay=args.delay,
        jitter=args.jitter,
        shuffle=args.shuffle,
        timeout=args.timeout,
        retries=args.retries,
        max_split_depth=args.max_split_depth,
        max_prefix_depth=args.max_prefix_depth,
        stealth=args.stealth,
        deref_aliases=args.deref_aliases,
        follow_referrals=args.follow_referrals,
    )
    logger = Logger(
        quiet=args.quiet or (args.stealth and not args.verbose),
        verbose=args.verbose,
    )
    stats = Stats()
    started = utc_now()
    metadata = {
        "target": args.url,
        "auth": args.auth,
        "mode": "stealth" if args.stealth else "normal",
        "filter": output_filter,
        "page-size": args.page_size,
        "workers": args.workers,
        "delay": args.delay,
        "jitter": args.jitter,
    }
    writer = OutputWriter(args.output_dir, args.output_prefix, started, metadata)
    complete = False
    try:
        logger.info("Reading RootDSE and namingContexts")
        discovered: list[str] = []
        try:
            discovery_connection = build_connection(args, password)
            try:
                discovery_client = SearchClient(discovery_connection, config, stats, logger)
                root_entries = discovery_client.search("", DISCOVERY_FILTER, ldap3.BASE, FULL_ATTRIBUTES)
                writer.write_entries(root_entries)
                discovered = naming_contexts_from_root(root_entries)
            finally:
                discovery_connection.unbind()
        except Exception as exc:
            if not (args.base or args.extra_base):
                raise
            message = f"RootDSE discovery failed; using explicitly supplied base(s): {exc}"
            logger.warning(message)
            writer.note(message)

        bases = list(args.base or discovered)
        bases.extend(args.extra_base or [])
        if args.include_config:
            bases.append("cn=config")
        unique_bases = list({canonical_dn(base): base for base in bases if base}.values())
        if not unique_bases:
            raise CrawlError("RootDSE advertised no namingContexts; provide --base explicitly")
        if config.shuffle:
            random.SystemRandom().shuffle(unique_bases)
        logger.info(f"Discovered {len(unique_bases)} base(s) for collection")

        def worker(base: str) -> None:
            connection = build_connection(args, password)
            try:
                client = SearchClient(connection, config, stats, logger)
                RecursiveCrawler(client, writer, output_filter, config, stats, logger).crawl(base)
            finally:
                connection.unbind()

        with ThreadPoolExecutor(max_workers=config.workers, thread_name_prefix="ldap-enum") as executor:
            futures = {executor.submit(worker, base): base for base in unique_bases}
            for future in as_completed(futures):
                base = futures[future]
                try:
                    future.result()
                    logger.info(f"Completed base: {base}")
                except Exception as exc:
                    message = f"incomplete base {base}: {exc}"
                    stats.fail(message)
                    writer.note(message)
                    logger.warning(message)
        complete = not stats.failures
        return 0 if complete else 1
    except Exception as exc:
        stats.fail(str(exc))
        writer.note(str(exc))
        logger.error(str(exc))
        return 1
    finally:
        writer.close(complete, stats)
        print(f"[i] TXT:  {writer.txt_path}")
        print(f"[i] LDIF: {writer.ldif_path}")
        print(
            f"[i] Entries: {writer.entries}; queries: {stats.queries}; "
            f"splits: {stats.splits}; failures: {len(stats.failures)}; complete: {complete}"
        )


def main() -> int:
    parser = make_parser()
    args = parser.parse_args()
    try:
        return run(args, parser)
    except KeyboardInterrupt:
        print("\n[x] Interrupted", file=sys.stderr)
        return 130
    except (CrawlError, OSError, ValueError) as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
