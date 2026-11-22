#!/usr/bin/env python3
"""Check reader identity and cache isolation without downloading an SDK."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from dartvm_fetch_build import DartLibInfo
from extract_dart_info import find_snapshot_symbol
from reader_profiles import (
    SHOREBIRD_ENGINE, SHOREBIRD_HASH, SHOREBIRD_PROFILE,
    reader_profile, verify_engine_profile,
    RUNTIME_PROFILES, runtime_profile,
    RuntimeProfile, candidate_profiles, profile_cmake_options,
)


class ReaderProfiles(unittest.TestCase):
    def test_shared_layout_keeps_format_artifacts_distinct_and_requires_probes(self):
        from reader_compatibility import ReaderSelection
        shared = 'AUTHORED_SHARED_LAYOUT'
        definitions = {
            'authored_first': RuntimeProfile('3.10.0', '1' * 32, '2' * 40, '3' * 40,
                                            shared, 'authored.patch', 'guarded_relocations_v1'),
            'authored_second': RuntimeProfile('3.10.9', '4' * 32, '5' * 40, '6' * 40,
                                             shared, 'authored.patch', 'guarded_relocations_v1'),
        }
        with patch.dict(RUNTIME_PROFILES, definitions, clear=True):
            first = DartLibInfo('3.10.0', 'android', 'arm64', True, '1' * 32)
            second = DartLibInfo('3.10.9', 'android', 'arm64', True, '4' * 32)
            self.assertEqual(first.reader_profile, 'authored_first')
            self.assertEqual(second.reader_profile, 'authored_second')
            self.assertNotEqual(first.sdk_key, second.sdk_key)
            self.assertNotEqual(first.lib_name, second.lib_name)
            for name in definitions:
                self.assertEqual(profile_cmake_options(name), ['-D' + shared + '=ON'])
                self.assertTrue(ReaderSelection(name, definitions[name].version,
                                                definitions[name].engine).needs_probe)
            self.assertEqual(candidate_profiles('3.10.1', 'android', 'arm64', True, '1' * 32),
                             ('authored_first',))
            self.assertEqual(candidate_profiles('3.10.1', 'android', 'arm64', True, '4' * 32),
                             ('authored_second',))
            self.assertEqual(candidate_profiles('3.10.1', 'android', 'arm64', True, '0' * 32), ())

    def test_every_profile_has_its_own_base_patch_engine_and_target(self):
        keys = set()
        for name, profile in RUNTIME_PROFILES.items():
            with self.subTest(profile=name):
                self.assertEqual(runtime_profile(name), profile)
                info = DartLibInfo(profile.version, 'android', 'arm64', True, profile.snapshot_hash)
                self.assertEqual(info.reader_profile, name)
                self.assertNotIn(info.sdk_key, keys)
                keys.add(info.sdk_key)
                self.assertTrue((Path(__file__).resolve().parents[2] / 'scripts' / profile.patch).is_file())
                flags = {'product', 'no-shared_data', 'compressed-pointers'}
                if profile.legacy_features:
                    flags = {'product', 'no-code_comments', 'no-dwarf_stack_traces_mode',
                             'dedup_instructions', 'no-tsan', 'no-msan', 'arm64',
                             'android', 'compressed-pointers'}
                verify_engine_profile(name, [profile.engine], flags)
                for other in RUNTIME_PROFILES.values():
                    if other != profile:
                        with self.assertRaises(RuntimeError):
                            verify_engine_profile(name, [other.engine], flags)
                for target in [(profile.version, 'ios', 'arm64', True),
                               (profile.version, 'android', 'x64', True),
                               (profile.version, 'android', 'arm64', False),
                               ('0.0.0', 'android', 'arm64', True)]:
                    with self.assertRaises(RuntimeError):
                        reader_profile(*target, profile.snapshot_hash)
                for flag in flags:
                    with self.assertRaises(RuntimeError):
                        verify_engine_profile(name, [profile.engine], flags - {flag})
        with self.assertRaises(ValueError):
            runtime_profile('authored-unknown-profile')

    def test_known_reader(self):
        self.assertEqual(reader_profile('3.13.5', 'android', 'arm64', True,
                                        SHOREBIRD_HASH), SHOREBIRD_PROFILE)

    def test_ordinary_readers_keep_existing_keys(self):
        for version in ('3.11.0', '3.12.0', '3.13.0', '3.13.5'):
            with self.subTest(version=version):
                info = DartLibInfo(version, 'android', 'arm64', True, '0' * 32)
                self.assertIsNone(info.reader_profile)
                self.assertEqual(info.sdk_key, version)
                self.assertEqual(info.lib_name, f'dartvm{version}_android_arm64')

    def test_known_hash_with_wrong_target_is_rejected(self):
        for target in [('3.13.0', 'android', 'arm64', True),
                       ('3.13.5', 'ios', 'arm64', True),
                       ('3.13.5', 'android', 'x64', True),
                       ('3.13.5', 'android', 'arm64', False)]:
            with self.subTest(target=target), self.assertRaises(RuntimeError):
                reader_profile(*target, SHOREBIRD_HASH)

    def test_engine_and_flags_are_required(self):
        flags = {'product', 'no-shared_data', 'compressed-pointers'}
        verify_engine_profile(SHOREBIRD_PROFILE, [SHOREBIRD_ENGINE], flags)
        with self.assertRaises(RuntimeError):
            verify_engine_profile(SHOREBIRD_PROFILE, ['0' * 40], flags)
        for flag in flags:
            with self.subTest(missing=flag), self.assertRaises(RuntimeError):
                verify_engine_profile(SHOREBIRD_PROFILE, [SHOREBIRD_ENGINE], flags - {flag})

    def test_custom_and_official_cache_keys_cannot_collide(self):
        custom = DartLibInfo('3.13.5', 'android', 'arm64', True, SHOREBIRD_HASH)
        official = DartLibInfo('3.13.5', 'android', 'arm64', True, '0' * 32)
        self.assertNotEqual(custom.sdk_key, official.sdk_key)
        self.assertNotEqual(custom.lib_name, official.lib_name)
        self.assertIn(SHOREBIRD_HASH, custom.sdk_key)

    def test_both_snapshot_data_names(self):
        class Symbols:
            def __init__(self, name): self.name = name
            def get_symbol_by_name(self, name):
                return [self.name] if name == self.name else None

        for name in ('_kDartVmSnapshotData', '_kDartSnapshotData'):
            self.assertEqual(find_snapshot_symbol(Symbols(name)), name)
        self.assertIsNone(find_snapshot_symbol(Symbols('_kDartSnapshotText')))
        self.assertIsNone(find_snapshot_symbol(None))


if __name__ == '__main__':
    unittest.main()
