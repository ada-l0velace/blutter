from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from reader_profiles import runtime_profile, verify_engine_profile
from reader_compatibility import ReaderSelection


class LegacyProfile(unittest.TestCase):
    def setUp(self):
        self.profile = runtime_profile('shorebird_4503')
        self.flags = ['product', 'no-code_comments', 'no-dwarf_stack_traces_mode',
                      'dedup_instructions', 'no-tsan', 'no-msan', 'arm64',
                      'android', 'compressed-pointers']

    def verify(self, flags):
        verify_engine_profile('shorebird_4503', [self.profile.engine], flags)

    def test_both_stack_trace_modes_require_original_input_proof(self):
        self.verify(self.flags)
        self.verify(['dwarf_stack_traces_mode' if flag == 'no-dwarf_stack_traces_mode'
                     else flag for flag in self.flags])
        self.assertTrue(ReaderSelection('shorebird_4503', '3.7.0', self.profile.engine).needs_probe)

    def test_missing_required_features_are_rejected(self):
        for feature in self.flags:
            with self.subTest(feature=feature), self.assertRaises(RuntimeError):
                self.verify([flag for flag in self.flags if flag != feature])

    def test_unproved_extra_features_are_rejected(self):
        for feature in ['shared_data', 'no-shared_data', 'ios', 'profile']:
            with self.subTest(feature=feature), self.assertRaises(RuntimeError):
                self.verify(self.flags + [feature])

    def test_conflicting_duplicate_or_missing_mode_is_rejected(self):
        variants = [self.flags + ['dwarf_stack_traces_mode'], self.flags + ['product'],
                    [flag for flag in self.flags if flag != 'no-dwarf_stack_traces_mode']]
        for flags in variants:
            with self.subTest(flags=flags), self.assertRaises(RuntimeError):
                self.verify(flags)

    def test_unverified_engine_is_rejected(self):
        with self.assertRaises(RuntimeError):
            verify_engine_profile('shorebird_4503', ['0' * 40], self.flags)


if __name__ == '__main__':
    unittest.main()
