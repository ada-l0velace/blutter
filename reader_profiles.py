"""Explicit snapshot readers. A failed official download is not identification."""
from dataclasses import dataclass

SHOREBIRD_HASH = '3c9c63bc42bff27a9fd51d020f3771ec'
SHOREBIRD_ENGINE = '4b936a0c03e13389ddfb1ac48823f187964975c2'
SHOREBIRD_BASE = '04bcd1036cdc799ac6564988f159ee454d42c822'
SHOREBIRD_PROFILE = 'shorebird_3c9c'
SHOREBIRD_312_HASH = '839937ddd3133a1c0758aeeefce5448c'
SHOREBIRD_312_ENGINE = 'a787a8fe98e99918255bb4bf4835f6ae010c1035'
SHOREBIRD_312_BASE = 'd684a576a6aa954ae107a03b2b4e1d61c3bebe93'
SHOREBIRD_312_PROFILE = 'shorebird_8399'


@dataclass(frozen=True)
class RuntimeProfile:
    version: str
    snapshot_hash: str
    engine: str
    source_base: str
    macro: str
    patch: str
    abi_probe: str = 'guarded'
    probe_required: bool = False
    legacy_features: bool = False
    source_candidates: bool = True


RUNTIME_PROFILES = {
    'shorebird_7be3': RuntimeProfile('3.9.0', '7be357502684025ba3bb3e785795aa94',
                                     '6c542d08a74643ea420d8ca8aa12d98369da540c',
                                     '54588cb8088890ea08fe1a31b95efe478a4609b5',
                                     'BLUTTER_SHOREBIRD_7BE3', 'shorebird_7be3_runtime.patch',
                                     'guarded_relocations_v1', probe_required=True),
    'shorebird_c67c': RuntimeProfile('3.8.0', 'c67c1c9eba001c099d90934b38e2c56d',
                                     '73a8f8379bfb9aa6499a2e435d5777c164b986b3',
                                     'b04011c77cd93e6ab9144af37976733b558d716c',
                                     'BLUTTER_SHOREBIRD_C67C', 'shorebird_c67c_runtime.patch',
                                     'guarded_relocations_v1', probe_required=True, legacy_features=True),
    'shorebird_4503': RuntimeProfile('3.7.0', '4503042644b89eff5f27927329b366e1',
                                     'ac75ff6df8576a68e545685306011788a54b5cd7',
                                     'a8bfb132c5f7b9555d13ea79eaf0eaa77825824d',
                                     'BLUTTER_SHOREBIRD_4503', 'shorebird_4503_runtime.patch',
                                     'guarded_relocations_v1', probe_required=True, legacy_features=True, source_candidates=False),
    'shorebird_0dfa': RuntimeProfile('3.7.0', '0dfab2217405b81801af50c522e8ba44',
                                     'a9aaaaf0919d79fa02e144f03793e868d1bb1b55',
                                     'a8bfb132c5f7b9555d13ea79eaf0eaa77825824d',
                                     'BLUTTER_SHOREBIRD_4503', 'shorebird_4503_runtime.patch',
                                     'guarded_relocations_v1', probe_required=True, legacy_features=True, source_candidates=False),
    'shorebird_a294': RuntimeProfile('3.7.2', 'a29469ee3f3679f959535b76b44e7fc3',
                                     '82e21760c682fccf052b0329ebfd34efa7eeff68',
                                     '9594995093f642957b780603c6435d9e7a61b923',
                                     'BLUTTER_SHOREBIRD_4503', 'shorebird_4503_runtime.patch',
                                     'guarded_relocations_v1', probe_required=True, legacy_features=True, source_candidates=False),
    'shorebird_fee3': RuntimeProfile('3.7.2', 'fee3de0d0af52c31bb081d4226a13a42',
                                     'c4daf6fc1f2997fe174d46d722fe15ca6c32d5c7',
                                     '9594995093f642957b780603c6435d9e7a61b923',
                                     'BLUTTER_SHOREBIRD_4503', 'shorebird_4503_runtime.patch',
                                     'guarded_relocations_v1', probe_required=True, legacy_features=True, source_candidates=False),
    'shorebird_3b9d': RuntimeProfile('3.12.0', '3b9dd32ebfb285543e9955e017f2d6f9',
                                     '6500c84eba818b598fb967bd0276e6e50cdd02c9',
                                     '98116461144f4429ab873f8497023a5ec3b08127',
                                     'BLUTTER_SHOREBIRD_8399', 'shorebird_8399_runtime.patch',
                                     probe_required=True),
    'shorebird_270d': RuntimeProfile('3.13.7', '270d238dfe6d46dd89e5a6bccb71fcd6',
                                     '3f9fd7b230491dab27d914895c601ef1305ae0b4',
                                     '416e33b0ffaef062a60ec966bb8c82ed2b83f128',
                                     'BLUTTER_SHOREBIRD_3C9C', 'shorebird_3c9c_runtime.patch',
                                     probe_required=True),
    'shorebird_8768': RuntimeProfile('3.13.7', '8768db8be79c422430ba6e69be750f8b',
                                     'c99fa680350f97a951ff5b59f7bad41c2f15f3f9',
                                     '416e33b0ffaef062a60ec966bb8c82ed2b83f128',
                                     'BLUTTER_SHOREBIRD_8768', 'shorebird_8768_runtime.patch',
                                     'arm64_stub_layout_v1',
                                     probe_required=True),
    'shorebird_4ab1': RuntimeProfile('3.13.7', '4ab1aa959911a8b6fb460f692968d197',
                                     '38855c84ca367c58165b8e3844dd7d6a99dec844',
                                     '416e33b0ffaef062a60ec966bb8c82ed2b83f128',
                                     'BLUTTER_SHOREBIRD_4AB1', 'shorebird_3c9c_runtime.patch',
                                     'arm64_stub_layout_4ab1', source_candidates=False),
    'shorebird_bc05': RuntimeProfile('3.11.0', 'bc05d4f613fbdf7e168164a9d12fb895',
                                     'c10186c6dcacd5a481b0a0cb6587830cf974e5bd',
                                     '1a420a3f9a9ae64426d90b711cf1e6d73e953f23',
                                     'BLUTTER_SHOREBIRD_7D8F', 'shorebird_7d8f_runtime.patch',
                                     probe_required=True),
    'shorebird_2b8c': RuntimeProfile('3.12.2', '2b8c174ed4a6df16d4c081e0ea77326f',
                                     '27bc060323bfdfe2f5b6732174d4e499e74eca70',
                                     'd684a576a6aa954ae107a03b2b4e1d61c3bebe93',
                                     'BLUTTER_SHOREBIRD_8399', 'shorebird_8399_runtime.patch',
                                     probe_required=True),
    'shorebird_6bb4': RuntimeProfile('3.10.0', '6bb4b502aa008f00b70e1c7259d257fa',
                                     'aadc5100597a5330de0ec89b144f95ec96e8f66f',
                                     'b1a587b650acd12239743dd1f9d88d6fe19ae442',
                                     'BLUTTER_SHOREBIRD_DB65', 'shorebird_db65_runtime.patch',
                                     'guarded_relocations_v1'),
    'shorebird_db65': RuntimeProfile('3.10.9', 'db65a563da4e182bf14dd4caee095ad7',
                                     'dda6221689d0b21dabed81b20f6a13c89cb0b5a2',
                                     '7c8a3e077e8a3c6209c865301aada26e9fde764a',
                                     'BLUTTER_SHOREBIRD_DB65', 'shorebird_db65_runtime.patch',
                                     'guarded_relocations_v1'),
    'shorebird_8e28': RuntimeProfile('3.14.0', '8e28b94265ff5ea43f84020cf593132c',
                                     'e667079e010d31b603f042eb97fe29d641a31a4f',
                                     'fa8c1270c374c1346931583a17c3b7f278d3822d',
                                     'BLUTTER_SHOREBIRD_26A7', 'shorebird_8e28_runtime.patch',
                                     'arm64_stub_layout_v1'),
    'shorebird_26a7': RuntimeProfile('3.14.0', '26a7b50c0924ef9952d7cc8b84c67e13',
                                     'f0a7d29193ea6e077e02080a3511b405a4401b6f',
                                     'fa8c1270c374c1346931583a17c3b7f278d3822d',
                                     'BLUTTER_SHOREBIRD_26A7', 'shorebird_26a7_runtime.patch',
                                     'arm64_stub_layout_v1'),
    'shorebird_7d8f': RuntimeProfile('3.11.4', '7d8fb82a698d78184f7d1e3bbc00540a',
                                     'a8578c0205c4f52bc8a0d07c5d75f2a19e208187',
                                     '02abc57898bebc334a997e609ce5827c8ef207d7',
                                     'BLUTTER_SHOREBIRD_7D8F', 'shorebird_7d8f_runtime.patch'),
    SHOREBIRD_PROFILE: RuntimeProfile('3.13.5', SHOREBIRD_HASH, SHOREBIRD_ENGINE,
                                     SHOREBIRD_BASE, 'BLUTTER_SHOREBIRD_3C9C',
                                     'shorebird_3c9c_runtime.patch'),
    SHOREBIRD_312_PROFILE: RuntimeProfile('3.12.2', SHOREBIRD_312_HASH,
                                         SHOREBIRD_312_ENGINE, SHOREBIRD_312_BASE,
                                         'BLUTTER_SHOREBIRD_8399',
                                         'shorebird_8399_runtime.patch'),
}


def runtime_profile(name):
    if name is None:
        return None
    if name not in RUNTIME_PROFILES:
        raise ValueError(f'Unknown runtime reader profile: {name}')
    return RUNTIME_PROFILES[name]

# Runtime-format identifiers, independent of individual application contents.
UNSUPPORTED_FORMATS = {}


def reader_profile(version, os_name, arch, compressed, snapshot_hash):
    if snapshot_hash in UNSUPPORTED_FORMATS:
        raise RuntimeError(
            f'Unsupported snapshot format: {UNSUPPORTED_FORMATS[snapshot_hash]} '
            f'({snapshot_hash}). A compatible reader has not been verified; '
            'an upstream SDK download or hash replacement will not supply one.')
    matching = [(name, profile) for name, profile in RUNTIME_PROFILES.items()
                if snapshot_hash == profile.snapshot_hash]
    for name, profile in matching:
        if (version, os_name, arch, compressed) == (profile.version, 'android', 'arm64', True):
            return name
    if matching:
        versions = ', '.join(sorted({profile.version for _, profile in matching}))
        raise RuntimeError(f'Known Shorebird snapshot requires Dart {versions}, Android ARM64 and compressed pointers')
    return None


def verify_engine_profile(profile, engine_ids, flags):
    selected = runtime_profile(profile)
    if selected:
        if selected.engine not in engine_ids:
            raise RuntimeError('Shorebird snapshot matches, but the engine revision is unverified')
        verify_profile_features(profile, flags)


def verify_profile_features(profile, flags):
    if not runtime_profile(profile).legacy_features:
        verify_build_flags(flags)
        return
    expected = {'product', 'no-code_comments', 'dedup_instructions', 'no-tsan',
                'no-msan', 'arm64', 'android', 'compressed-pointers'}
    dwarf_modes = {'dwarf_stack_traces_mode', 'no-dwarf_stack_traces_mode'}
    observed = set(flags)
    if (len(observed & dwarf_modes) != 1 or
            observed - dwarf_modes != expected or len(flags) != len(expected) + 1):
        raise RuntimeError('Unsupported legacy snapshot feature set')

def verify_build_flags(flags):
    required = {'product', 'no-shared_data', 'compressed-pointers'}
    if not required.issubset(flags):
        raise RuntimeError('Unsupported build flags for the Shorebird snapshot reader')


def candidate_profiles(version, os_name, arch, compressed, snapshot_hash):
    """Candidate discovery only; each unregistered build still requires probing."""
    if (snapshot_hash in UNSUPPORTED_FORMATS or
            (os_name, arch, compressed) != ('android', 'arm64', True)):
        return ()
    minor = version.split('.')[:2]
    implementations = {}
    for name, profile in RUNTIME_PROFILES.items():
        if profile.snapshot_hash == snapshot_hash and profile.version.split('.')[:2] == minor:
            key = (profile.version, profile.source_base, profile.macro, profile.patch)
            implementations.setdefault(key, name)
    return tuple(implementations.values())


def profile_cmake_options(selected):
    active = runtime_profile(selected).macro if selected else None
    return [f'-D{macro}={"ON" if macro == active else "OFF"}'
            for macro in sorted({p.macro for p in RUNTIME_PROFILES.values()})]
