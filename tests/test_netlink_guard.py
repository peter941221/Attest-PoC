from __future__ import annotations

import copy
import ctypes
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from audit_harness.provider import CoverageEnvelope, ObservedCompletion, ObservationError
from audit_harness.rpc_provider import UnixCollectorProvider
from tests.observer_fixtures import complete_coverage
from zro_attest.canonical import response_commitment
from zro_attest.netlink_guard import GUARD_HOOKS, inspect_netlink_guard_readiness, validate_netlink_guard

ROOT = Path(__file__).resolve().parents[1]
DIGEST = "sha256:" + "8" * 64
NATIVE_COMPILER = shutil.which("clang") or shutil.which("clang-18")


def guard_fixture() -> dict:
    return {"version":"netlink-query-v1", "enforcement":"bpf-lsm-copied-message", "namespace_inode":2,
            "object_digest":DIGEST, "attached_hooks":list(GUARD_HOOKS), "allowed_protocol":0,
            "allowed_message_types":[18,22], "message_bytes":20, "denied_operations":0, "allowed_queries":2}


class NetlinkEvidenceTests(unittest.TestCase):
    def test_valid_guard_is_customer_pinned(self):
        value = guard_fixture()
        self.assertEqual(validate_netlink_guard(value, 2, DIGEST), value)
        self.assertEqual(len(value["attached_hooks"]), 6)

    def test_missing_fields_are_rejected(self):
        for field in guard_fixture():
            value = guard_fixture()
            del value[field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_netlink_guard(value, 2, DIGEST)

    def test_wrong_policy_identity_or_counter_is_rejected(self):
        for changed in ({"version":"other"}, {"enforcement":"user-memory"}, {"namespace_inode":1},
                        {"namespace_inode":True}, {"object_digest":"sha256:"+"0"*64}, {"attached_hooks":GUARD_HOOKS[:-1]},
                        {"attached_hooks":[hook for hook in GUARD_HOOKS if hook != "guard_socket_options"]},
                        {"allowed_message_types":[18,22,26]}, {"allowed_protocol":True}, {"allowed_protocol":16},
                        {"message_bytes":17}, {"denied_operations":1}, {"denied_operations":False},
                        {"allowed_queries":-1}, {"allowed_queries":True}, {"extra":"ignored"}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                validate_netlink_guard({**guard_fixture(), **changed}, 2, DIGEST)
        for digest in (None, "", "sha256:missing"):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                validate_netlink_guard(guard_fixture(), 2, digest)

    def test_active_lsm_is_not_compile_configuration_or_attachment(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/"lsm"
            for text, expected in (("capability,apparmor\n", False), ("bpf_lsm\n", False), ("capability,bpf,apparmor\n", True)):
                path.write_text(text, encoding="ascii")
                report = inspect_netlink_guard_readiness(path)
                self.assertEqual(report["bpf_lsm_active"], expected)
                self.assertIs(report["production_usable"], False)
            self.assertEqual(inspect_netlink_guard_readiness(Path(temporary)/"absent")["reason"], "ACTIVE_LSM_UNREADABLE")

    def observation(self, coverage: dict) -> ObservedCompletion:
        envelope = CoverageEnvelope.from_dict(coverage)
        body = {"choices":[]}
        return ObservedCompletion(body, "request", response_commitment(body), "linux-request-v1", True, 0, UnixCollectorProvider._counters(envelope), envelope)

    def test_v4_guard_is_round_tripped_and_required_for_strict(self):
        coverage = complete_coverage("request", {"choices":[]})
        coverage.update(syscall_abi_version="linux-syscall-v4", netlink_guard=guard_fixture())
        observation = self.observation(coverage)
        self.assertEqual(observation.coverage.as_dict(), coverage)
        observation.require_complete("request", expected_collector_digest=coverage["collector_binary_digest"], expected_netlink_guard_digest=DIGEST)
        for missing in ("netlink_guard",):
            changed = copy.deepcopy(coverage)
            del changed[missing]
            with self.assertRaisesRegex(ObservationError, "netlink"):
                self.observation(changed).require_complete("request", expected_collector_digest=coverage["collector_binary_digest"], expected_netlink_guard_digest=DIGEST)
        with self.assertRaisesRegex(ObservationError, "netlink"):
            observation.require_complete("request", expected_collector_digest=coverage["collector_binary_digest"])

    def test_pinned_guard_cannot_be_downgraded_to_v3(self):
        coverage = complete_coverage("request", {"choices":[]})
        with self.assertRaisesRegex(ObservationError, "downgrade"):
            self.observation(coverage).require_complete("request", expected_collector_digest=coverage["collector_binary_digest"], expected_netlink_guard_digest=DIGEST)
        coverage["netlink_guard"] = guard_fixture()
        with self.assertRaisesRegex(ObservationError, "downgrade"):
            self.observation(coverage).require_complete("request", expected_collector_digest=coverage["collector_binary_digest"])

    def test_guard_tampering_changes_the_sp1_bound_coverage(self):
        from zro_attest.audit_v5 import digest_coverage
        coverage = complete_coverage("request", {"choices":[]})
        coverage.update(syscall_abi_version="linux-syscall-v4", netlink_guard=guard_fixture())
        changed = copy.deepcopy(coverage)
        changed["netlink_guard"]["object_digest"] = "sha256:"+"0"*64
        self.assertNotEqual(digest_coverage(coverage), digest_coverage(changed))


@unittest.skipUnless(sys.platform == "linux" and NATIVE_COMPILER, "requires Linux clang for the shared kernel-message validator")
class NativeQueryPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        library = Path(cls.temporary.name)/"policy.so"
        source = '#include <string.h>\n#include "netlink_query.h"\n_Static_assert(sizeof(struct zro_netlink_query)==20,"ABI");\nint check_query(const void *bytes,unsigned int length){struct zro_netlink_query query;if(length<20)return 0;memcpy(&query,bytes,20);return zro_netlink_query_allowed(&query,length);}\nint check_socket_type(unsigned int type){return zro_netlink_socket_type_allowed(type);}\n'
        result = subprocess.run([NATIVE_COMPILER, "-x", "c", "-shared", "-fPIC", "-O2", "-Wall", "-Werror", "-I", str(ROOT/"observer_collector/bpf"), "-o", str(library), "-"], input=source, text=True, capture_output=True, timeout=30)
        if result.returncode:
            raise AssertionError(result.stderr)
        cls.library = ctypes.CDLL(str(library))
        cls.library.check_query.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        cls.library.check_query.restype = ctypes.c_int
        cls.library.check_socket_type.argtypes = [ctypes.c_uint]
        cls.library.check_socket_type.restype = ctypes.c_int

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def check(self, message: bytes) -> bool:
        buffer = ctypes.create_string_buffer(message)
        return bool(self.library.check_query(buffer, len(message)))

    def message(self, kind: int = 18, flags: int = 0x301, length: int = 20, sender: int = 0, family: int = 0, padding: bytes = b"\0\0\0") -> bytes:
        return struct.pack("=IHHIIB3s", length, kind, flags, 1, sender, family, padding)

    def test_exact_interface_queries_are_allowed(self):
        for kind in (18, 22):
            self.assertTrue(self.check(self.message(kind)))

    def test_mutations_and_other_read_operations_are_denied(self):
        for kind in (16, 17, 19, 20, 21, 26, 28, 0xffff):
            with self.subTest(kind=kind):
                self.assertFalse(self.check(self.message(kind)))

    def test_batches_truncation_and_unapproved_flags_are_denied(self):
        message = self.message()
        for candidate in (message[:17], message+message, message+b"\0", self.message(length=17),
                          self.message(flags=0x305), self.message(sender=1), self.message(family=2), self.message(padding=b"x\0\0")):
            with self.subTest(candidate=candidate):
                self.assertFalse(self.check(candidate))

    def test_real_glibc_raw_cloexec_type_is_allowed_but_other_types_are_denied(self):
        self.assertTrue(self.library.check_socket_type(2 | 0x80000))
        for value in (2, 3, 3 | 0x80000, 1 | 0x80000, 2 | 0x800, 2 | 0x80000 | 0x800):
            with self.subTest(value=value):
                self.assertFalse(self.library.check_socket_type(value))
