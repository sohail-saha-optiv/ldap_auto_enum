import argparse
import base64
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import ldap3

import ldap_auto_enum as lae


def entry(dn, **attributes):
    return {"dn": dn, "attributes": attributes}


def sample_entries():
    return [
        entry(
            "dc=test,dc=com",
            namingContexts=["dc=test,dc=com"],
            objectClass=["top", "domain"],
        ),
        entry(
            "ou=people,dc=test,dc=com",
            objectClass=["top", "organizationalUnit"],
            ou=["people"],
        ),
        entry(
            "uid=alice,ou=people,dc=test,dc=com",
            objectClass=["top", "person", "posixAccount"],
            objectCategory=["person"],
            uid=["alice"],
            cn=["alice"],
            userPassword=[b"\x00"],
        ),
        entry(
            "uid=bob,ou=people,dc=test,dc=com",
            objectClass=["top", "person", "posixAccount"],
            objectCategory=["person"],
            uid=["bob"],
            cn=["bob"],
        ),
    ]


def values(entry_dict, attribute):
    attrs = entry_dict.get("attributes", {})
    for name, value in attrs.items():
        if name.casefold() == attribute.casefold():
            if isinstance(value, (list, tuple, set)):
                return list(value)
            return [value]
    return None


def leaf_matches(leaf, entry_dict):
    attribute, expected = leaf.split("=", 1)
    actual = values(entry_dict, attribute)
    if expected == "*":
        return actual is not None
    if actual is None:
        return False
    rendered = [str(item).casefold() for item in actual]
    expected = expected.casefold()
    if expected.endswith("*"):
        prefix = expected[:-1]
        return any(item.startswith(prefix) for item in rendered)
    return expected in rendered


def filter_matches(filter_text, entry_dict):
    text = filter_text.strip()

    def parse(position):
        if text[position] != "(":
            raise ValueError(f"Bad filter at {position}: {text}")
        operator = text[position + 1]
        if operator in "&|!":
            position += 2
            results = []
            while text[position] != ")":
                result, position = parse(position)
                results.append(result)
            position += 1
            if operator == "&":
                return all(results), position
            if operator == "|":
                return any(results), position
            if len(results) != 1:
                raise ValueError("NOT with multiple operands")
            return not results[0], position
        end = text.find(")", position)
        if end < 0:
            raise ValueError(f"Unclosed filter: {text}")
        return leaf_matches(text[position + 1:end], entry_dict), end + 1

    matched, final = parse(0)
    if final != len(text):
        raise ValueError(f"Trailing filter data: {text[final:]}")
    return matched


def parent_dn(dn):
    return dn.split(",", 1)[1] if "," in dn else ""


class FakeConnection:
    def __init__(self, entries, limiter=None):
        self.directory = {item["dn"].casefold(): item for item in entries}
        self.limiter = limiter or (lambda **kwargs: False)
        self.result = {"result": 0, "description": "success"}
        self.response = []
        self.extra_records = []
        self.last_deref = None

    def search(
        self,
        search_base,
        search_filter,
        search_scope,
        dereference_aliases,
        attributes,
        size_limit,
        time_limit,
        types_only,
        paged_size,
        paged_criticality,
        paged_cookie,
    ):
        self.last_deref = dereference_aliases
        base_fold = search_base.casefold()
        matches = []
        for dn, item in self.directory.items():
            if search_scope == ldap3.BASE:
                in_scope = dn == base_fold
            elif search_scope == ldap3.LEVEL:
                in_scope = parent_dn(dn).casefold() == base_fold
            else:
                in_scope = not base_fold or dn == base_fold or dn.endswith("," + base_fold)
            if in_scope and filter_matches(search_filter, item):
                matches.append(item)
        matches.sort(key=lambda item: item["dn"])
        limited = self.limiter(
            base=search_base,
            scope=search_scope,
            filter=search_filter,
            matches=matches,
        )
        if limited:
            code = 4 if limited is True else int(limited)
            description = "Size limit exceeded" if code in {4, 11} else "inappropriate matching"
            self.result = {"result": code, "description": description}
            self.response = matches[:1]
            return False

        page_index = int(paged_cookie or b"0")
        if paged_size:
            page = matches[page_index:page_index + 1]
            next_index = page_index + 1
            cookie = str(next_index).encode() if next_index < len(matches) else b""
        else:
            page = matches
            cookie = b""
        self.response = page + self.extra_records
        self.result = {
            "result": 0,
            "description": "success",
            "controls": {
                lae.PAGED_CONTROL: {"value": {"cookie": cookie, "size": len(matches)}}
            },
        }
        return True

    def unbind(self):
        return True


class CrawlerTestCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def config(self, **overrides):
        values = dict(
            page_size=1000,
            workers=1,
            delay=0.0,
            jitter=0.0,
            shuffle=False,
            timeout=1,
            retries=0,
            max_split_depth=16,
            max_prefix_depth=8,
            stealth=False,
            deref_aliases=False,
            follow_referrals=False,
        )
        values.update(overrides)
        return lae.CrawlConfig(**values)

    def make_crawler(self, entries, limiter=None, output_filter=lae.DISCOVERY_FILTER, **overrides):
        config = self.config(**overrides)
        stats = lae.Stats()
        logger = lae.Logger(quiet=True)
        writer = lae.OutputWriter(self.directory, "test", lae.utc_now(), {"test": True})
        connection = FakeConnection(entries, limiter)
        client = lae.SearchClient(connection, config, stats, logger)
        crawler = lae.RecursiveCrawler(client, writer, output_filter, config, stats, logger)
        return crawler, writer, stats

    def close_writer(self, writer, stats, complete=True):
        writer.close(complete, stats)
        return writer.txt_path.read_text(), writer.ldif_path.read_text()

    def test_recursive_subtree_limit_collects_every_entry(self):
        def limiter(**kwargs):
            return kwargs["scope"] == ldap3.SUBTREE

        crawler, writer, stats = self.make_crawler(sample_entries(), limiter)
        crawler.crawl("dc=test,dc=com")
        txt, ldif = self.close_writer(writer, stats)
        self.assertEqual(4, writer.entries)
        self.assertIn("uid=alice", txt)
        self.assertIn("uid=bob", txt)
        self.assertGreaterEqual(stats.splits, 3)

    def test_one_level_limit_uses_partitioning(self):
        def limiter(**kwargs):
            if kwargs["scope"] == ldap3.SUBTREE:
                return True
            return kwargs["scope"] == ldap3.LEVEL and kwargs["filter"] == lae.DISCOVERY_FILTER

        crawler, writer, stats = self.make_crawler(sample_entries(), limiter)
        crawler.crawl("dc=test,dc=com")
        self.close_writer(writer, stats)
        self.assertEqual(4, writer.entries)

    def test_prefix_limit_recurses_until_all_entries_are_found(self):
        def limiter(**kwargs):
            current_filter = kwargs["filter"]
            if kwargs["scope"] == ldap3.SUBTREE:
                return True
            if kwargs["scope"] == ldap3.LEVEL and current_filter == lae.DISCOVERY_FILTER:
                return True
            return current_filter == lae.and_filter(lae.DISCOVERY_FILTER, "(cn=*)") or current_filter == lae.and_filter(lae.DISCOVERY_FILTER, "(cn=a*)")

        crawler, writer, stats = self.make_crawler(sample_entries(), limiter)
        crawler.crawl("dc=test,dc=com")
        self.close_writer(writer, stats)
        self.assertEqual(4, writer.entries)

    def test_restricted_output_still_traverses_containers(self):
        def limiter(**kwargs):
            return kwargs["scope"] == ldap3.SUBTREE

        crawler, writer, stats = self.make_crawler(
            sample_entries(), limiter, output_filter=lae.build_output_filter(["users"], None)
        )
        crawler.crawl("dc=test,dc=com")
        txt, _ = self.close_writer(writer, stats)
        self.assertEqual(2, writer.entries)
        self.assertIn("uid=alice", txt)
        self.assertIn("uid=bob", txt)
        self.assertNotIn("dn: ou=people", txt)

    def test_paged_search_collects_multiple_pages(self):
        config = self.config(page_size=1)
        stats = lae.Stats()
        connection = FakeConnection(sample_entries())
        client = lae.SearchClient(connection, config, stats, lae.Logger(quiet=True))
        results = client.search("dc=test,dc=com", lae.DISCOVERY_FILTER, ldap3.SUBTREE, lae.FULL_ATTRIBUTES)
        self.assertEqual(4, len(results))
        self.assertGreaterEqual(stats.queries, 4)

    def test_persistent_limit_fails_closed(self):
        crawler, writer, stats = self.make_crawler(sample_entries(), lambda **kwargs: True)
        with self.assertRaises(lae.LimitExceeded):
            crawler.crawl("dc=test,dc=com")
        self.close_writer(writer, stats, complete=False)

    def test_ldif_encoding_and_timestamps(self):
        crawler, writer, stats = self.make_crawler(sample_entries())
        crawler.crawl("dc=test,dc=com")
        txt, ldif = self.close_writer(writer, stats)
        self.assertIn("# retrieved-at:", txt)
        self.assertIn("userPassword:: AA==", ldif)
        self.assertTrue(ldif.startswith("version: 1\n"))
        self.assertIn("# complete: true", ldif)
        self.assertEqual(0o600, stat.S_IMODE(writer.txt_path.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE(writer.ldif_path.stat().st_mode))

    def test_non_ascii_values_are_base64_encoded(self):
        rendered, encoded = lae.ldif_scalar("José")
        self.assertTrue(encoded)
        self.assertEqual(base64.b64encode("José".encode()).decode(), rendered)
        self.assertEqual(("plain", False), lae.ldif_scalar("plain"))

    def test_prefix_partition_covers_exact_and_non_ascii_values(self):
        entries = [
            entry("dc=prefix,dc=com", objectClass=["domain"]),
            entry("uid=a,dc=prefix,dc=com", objectClass=["person"], cn=["a"]),
            entry("uid=ab,dc=prefix,dc=com", objectClass=["person"], cn=["ab"]),
            entry("uid=aé,dc=prefix,dc=com", objectClass=["person"], cn=["aé"]),
        ]

        def limiter(**kwargs):
            current_filter = kwargs["filter"]
            if kwargs["scope"] == ldap3.SUBTREE:
                return True
            if kwargs["scope"] == ldap3.LEVEL and current_filter == lae.DISCOVERY_FILTER:
                return True
            return current_filter in {
                lae.and_filter(lae.DISCOVERY_FILTER, "(cn=*)"),
                lae.and_filter(lae.DISCOVERY_FILTER, "(cn=a*)"),
            }

        crawler, writer, stats = self.make_crawler(entries, limiter)
        crawler._children("dc=prefix,dc=com")
        children = crawler._children("dc=prefix,dc=com")
        self.assertEqual(
            {"uid=a,dc=prefix,dc=com", "uid=ab,dc=prefix,dc=com", "uid=aé,dc=prefix,dc=com"},
            set(children),
        )
        self.close_writer(writer, stats)

    def test_permanent_partition_error_fails_closed(self):
        def limiter(**kwargs):
            if kwargs["filter"] == lae.and_filter(lae.DISCOVERY_FILTER, "(cn=*)"):
                return 17
            return False

        crawler, writer, stats = self.make_crawler(sample_entries(), limiter)
        with self.assertRaises(lae.SearchFailed):
            crawler._partition_attribute("dc=test,dc=com", "cn", "", 0)
        self.close_writer(writer, stats, complete=False)

    def test_referral_fails_instead_of_creating_blank_entry(self):
        config = self.config()
        connection = FakeConnection(sample_entries())
        connection.extra_records = [{"type": "searchResRef", "uri": ["ldap://other.example"]}]
        client = lae.SearchClient(connection, config, lae.Stats(), lae.Logger(quiet=True))
        with self.assertRaisesRegex(lae.SearchFailed, "Unfollowed referral"):
            client.search("dc=test,dc=com", lae.DISCOVERY_FILTER, ldap3.SUBTREE, lae.FULL_ATTRIBUTES)

    def test_case_distinct_entries_are_not_merged(self):
        stats = lae.Stats()
        writer = lae.OutputWriter(self.directory, "case", lae.utc_now(), {})
        writer.write_entries([
            entry("cn=Foo,dc=test,dc=com", objectClass=["person"]),
            entry("cn=foo,dc=test,dc=com", objectClass=["person"]),
        ])
        self.assertEqual(2, writer.entries)
        self.close_writer(writer, stats)

    def test_alias_option_is_forwarded_to_search(self):
        config = self.config(deref_aliases=True)
        connection = FakeConnection(sample_entries())
        client = lae.SearchClient(connection, config, lae.Stats(), lae.Logger(quiet=True))
        client.search("dc=test,dc=com", lae.DISCOVERY_FILTER, ldap3.SUBTREE, lae.FULL_ATTRIBUTES)
        self.assertEqual(ldap3.DEREF_ALWAYS, connection.last_deref)


class ConnectionBuildTestCase(unittest.TestCase):
    class ConnectionStub:
        def __init__(self):
            self.result = {"result": 0}
            self.tls_started = False

        def open(self):
            return True

        def start_tls(self):
            self.tls_started = True
            return True

        def bind(self):
            return True

        def unbind(self):
            return True

    def test_connection_uses_supported_ldap3_arguments(self):
        parser = lae.make_parser()
        args = parser.parse_args(["--url", "ldap://127.0.0.1", "--deref-aliases"])
        lae.apply_mode_defaults(args)
        lae.validate_args(args, parser)
        stub = self.ConnectionStub()
        with mock.patch.object(lae.ldap3, "Connection", return_value=stub) as constructor:
            lae.build_connection(args, None)
        kwargs = constructor.call_args.kwargs
        self.assertEqual(args.timeout, kwargs["receive_timeout"])
        self.assertNotIn("session_security", kwargs)
        self.assertEqual(ldap3.ANONYMOUS, kwargs["authentication"])

    def test_kerberos_encryption_is_rejected_explicitly(self):
        parser = lae.make_parser()
        args = parser.parse_args(["--url", "ldaps://127.0.0.1", "--auth", "kerberos", "--kerberos-encrypt"])
        lae.apply_mode_defaults(args)
        with self.assertRaises(SystemExit):
            lae.validate_args(args, parser)


class RunIntegrationTestCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.output_dir = Path(self.temp.name) / "results"
        self.full_entries = sample_entries() + [
            entry("", objectClass=["top"], namingContexts=["dc=test,dc=com"], supportedControl=[lae.PAGED_CONTROL])
        ]

    def tearDown(self):
        self.temp.cleanup()

    def args(self, parser, *extra):
        values = [
            "--url", "ldap://127.0.0.1",
            "--output-dir", str(self.output_dir),
            "--workers", "2",
        ]
        values.extend(extra)
        return parser.parse_args(values)

    def test_full_run_writes_complete_txt_and_ldif(self):
        parser = lae.make_parser()
        args = self.args(parser)
        lae.apply_mode_defaults(args)
        lae.validate_args(args, parser)

        def factory(_args, _password):
            return FakeConnection(self.full_entries)

        with mock.patch.object(lae, "build_connection", side_effect=factory), mock.patch("builtins.print"):
            result = lae.run(args, parser)
        self.assertEqual(0, result)
        txt_files = list(self.output_dir.glob("*.txt"))
        ldif_files = list(self.output_dir.glob("*.ldif"))
        self.assertEqual(1, len(txt_files))
        self.assertEqual(1, len(ldif_files))
        txt = txt_files[0].read_text()
        ldif = ldif_files[0].read_text()
        self.assertIn("uid=alice", txt)
        self.assertIn("# complete: true", txt)
        self.assertIn("# complete: true", ldif)
        self.assertIn("# entries-written: 5", txt)

    def test_full_run_marks_unresolved_failure_incomplete(self):
        parser = lae.make_parser()
        args = self.args(parser)
        lae.apply_mode_defaults(args)
        lae.validate_args(args, parser)

        def factory(_args, _password):
            return FakeConnection(self.full_entries, lambda **kwargs: True)

        with mock.patch.object(lae, "build_connection", side_effect=factory), mock.patch("builtins.print"):
            result = lae.run(args, parser)
        self.assertEqual(1, result)
        txt = next(self.output_dir.glob("*.txt")).read_text()
        self.assertIn("# complete: false", txt)

    def test_explicit_base_allows_rootdse_failure(self):
        parser = lae.make_parser()
        args = self.args(parser, "--base", "dc=test,dc=com")
        lae.apply_mode_defaults(args)
        lae.validate_args(args, parser)

        def limiter(**kwargs):
            return kwargs["base"] == ""

        def factory(_args, _password):
            return FakeConnection(self.full_entries, limiter)

        with mock.patch.object(lae, "build_connection", side_effect=factory), mock.patch("builtins.print"):
            result = lae.run(args, parser)
        self.assertEqual(0, result)
        txt = next(self.output_dir.glob("*.txt")).read_text()
        self.assertIn("RootDSE discovery failed", txt)
        self.assertIn("# complete: true", txt)


class CliTestCase(unittest.TestCase):
    def parse(self, *arguments):
        parser = lae.make_parser()
        return parser, parser.parse_args(list(arguments))

    def test_stealth_defaults(self):
        parser, args = self.parse("--url", "ldap://127.0.0.1", "--stealth")
        lae.apply_mode_defaults(args)
        lae.validate_args(args, parser)
        self.assertEqual(1, args.workers)
        self.assertEqual(100, args.page_size)
        self.assertEqual(2.0, args.delay)
        self.assertEqual(50.0, args.jitter)
        self.assertTrue(args.shuffle)
        self.assertEqual(20, args.timeout)
        self.assertEqual(5, args.retries)

    def test_normal_defaults(self):
        parser, args = self.parse("--url", "ldap://127.0.0.1")
        lae.apply_mode_defaults(args)
        lae.validate_args(args, parser)
        self.assertEqual(4, args.workers)
        self.assertEqual(1000, args.page_size)
        self.assertEqual(0.0, args.delay)
        self.assertFalse(args.shuffle)

    def test_simple_requires_username(self):
        parser, args = self.parse("--url", "ldap://127.0.0.1", "--auth", "simple")
        lae.apply_mode_defaults(args)
        with self.assertRaises(SystemExit):
            lae.validate_args(args, parser)

    def test_external_requires_certificate_and_tls(self):
        parser, args = self.parse("--url", "ldap://127.0.0.1", "--auth", "external")
        lae.apply_mode_defaults(args)
        with self.assertRaises(SystemExit):
            lae.validate_args(args, parser)

    def test_filter_and_only_are_mutually_exclusive(self):
        parser, args = self.parse("--url", "ldap://127.0.0.1", "--filter", "(cn=alice)", "--only", "users")
        lae.apply_mode_defaults(args)
        with self.assertRaises(SystemExit):
            lae.validate_args(args, parser)

    def test_root_naming_context_extraction(self):
        contexts = lae.naming_contexts_from_root(sample_entries())
        self.assertEqual(["dc=test,dc=com"], contexts)


if __name__ == "__main__":
    unittest.main()
