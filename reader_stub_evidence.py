"""Original Android ELF evidence for the source-backed ARM64 stub ABI contract."""
import bisect
import struct

from elftools.elf.elffile import ELFFile

from binary_input import open_binary_input, read_exact
from runtime_evidence import MAX_LIBRARY_BYTES, MAX_PROGRAM_HEADERS

MAX_RELOCATIONS = 1_000_000
MAX_STUB_BYTES = 64 * 1024
MAX_NAME_TABLE_CANDIDATES = 64
STUB_ABI_KINDS = ('arm64_stub_layout_v1', 'arm64_stub_layout_4ab1')


def require(condition, message):
    if not condition:
        raise RuntimeError('Reader probe rejected: ' + message)


def packed_relative_relocations(data, destinations=None):
    """Decode the bounded Android APS2 RELA subset, following bionic's iterator."""
    require(data[:4] == b'APS2', 'unsupported Android relocation encoding')
    position = 4

    def pop():
        nonlocal position
        value = 0
        for shift in range(0, 70, 7):
            require(position < len(data), 'truncated packed relocation integer')
            byte = data[position]
            position += 1
            value |= (byte & 127) << shift
            if byte < 128:
                value = value - (1 << (shift + 7)) if byte & 64 else value
                require(-(1 << 63) <= value < 1 << 64, 'oversized packed relocation integer')
                return value
        raise RuntimeError('Reader probe rejected: oversized packed relocation integer')

    count, address = pop(), pop()
    require(0 < count <= MAX_RELOCATIONS and address >= 0, 'invalid packed relocation count or base')
    info = addend = seen = 0
    relative = {}
    addresses = set()
    while seen < count:
        length, flags = pop(), pop()
        require(0 < length <= count - seen and 0 <= flags <= 15 and
                not (flags & 4 and not flags & 8), 'invalid packed relocation group')
        delta = pop() if flags & 2 else 0
        if flags & 1:
            info = pop()
        mode = flags & 12
        if mode == 12:
            addend += pop()
        elif mode != 8:
            addend = 0
        for _ in range(length):
            address += delta if flags & 2 else pop()
            if not flags & 1:
                info = pop()
            if mode == 8:
                addend += pop()
            require(0 <= address < 1 << 64 and 0 <= info < 1 << 64 and
                    -(1 << 63) <= addend < 1 << 64, 'packed relocation arithmetic overflow')
            require(address not in addresses, 'duplicate packed relocation address')
            addresses.add(address)
            if info & 0xffffffff == 1027:  # R_AARCH64_RELATIVE
                require(info >> 32 == 0 and address % 8 == 0 and address not in relative,
                        'invalid or duplicate relative relocation')
                relative[address] = addend
            seen += 1
    require(position == len(data), 'unread packed relocation bytes')
    if destinations is not None:
        destinations.update(addresses)
    return relative


def plain_relative_relocations(data, destinations=None):
    """Read bounded little-endian ELF64 RELA records, retaining relative pointers."""
    record = struct.Struct('<QQq')
    require(len(data) % record.size == 0 and
            0 < len(data) // record.size <= MAX_RELOCATIONS, 'invalid ELF64 RELA extent')
    relative, addresses = {}, set()
    for address, info, addend in record.iter_unpack(data):
        require(address not in addresses, 'duplicate ELF64 relocation address')
        addresses.add(address)
        if info & 0xffffffff == 1027:
            require(info >> 32 == 0 and address % 8 == 0,
                    'invalid relative ELF64 relocation')
            relative[address] = addend
    if destinations is not None:
        destinations.update(addresses)
    return relative


class OriginalElf:
    def __init__(self, path):
        with open_binary_input(path, 64, MAX_LIBRARY_BYTES) as (stream, size):
            elf = ELFFile(stream)
            require(elf.elfclass == 64 and elf.little_endian and elf['e_machine'] == 'EM_AARCH64',
                    'unsupported original stub ELF target')
            require(elf.num_segments() <= MAX_PROGRAM_HEADERS and elf.num_sections() <= 4096,
                    'excessive original stub ELF header count')
            stream.seek(0)
            self.data = read_exact(stream, size)
            self.loads = [dict(s.header) for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
            for s in self.loads:
                require(s['p_offset'] <= size and s['p_filesz'] <= size - s['p_offset'] and
                        s['p_filesz'] <= s['p_memsz'] and s['p_vaddr'] < 1 << 64 and
                        s['p_memsz'] <= (1 << 64) - s['p_vaddr'], 'invalid original stub ELF segment')
            relocation = elf.get_section_by_name('.rela.dyn')
            self.relocation_bytes = None
            self.relocation_encoding = None
            if relocation is not None:
                offset, length = relocation['sh_offset'], relocation['sh_size']
                require(offset <= size and length <= size - offset, 'unmapped relocation section')
                self.relocation_bytes = self.data[offset:offset + length]
                if relocation['sh_type'] == 'SHT_RELA':
                    require(relocation['sh_entsize'] == 24, 'invalid ELF64 RELA entry size')
                    self.relocation_encoding = 'rela'
                elif relocation['sh_type'] in (0x60000002, 'SHT_ANDROID_RELA'):
                    self.relocation_encoding = 'aps2'
                else:
                    raise RuntimeError('Reader probe rejected: unsupported Android relocation section')

    def read(self, address, length, executable=False):
        require(type(address) is int and type(length) is int and address >= 0 and
                0 <= length <= MAX_LIBRARY_BYTES, 'invalid original stub read')
        matches = [s for s in self.loads if s['p_vaddr'] <= address and
                   address + length <= s['p_vaddr'] + s['p_filesz'] and
                   (not executable or s['p_flags'] & 1)]
        require(len(matches) == 1, 'unmapped or ambiguous original stub extent')
        s = matches[0]
        offset = s['p_offset'] + address - s['p_vaddr']
        return self.data[offset:offset + length]

    def string_equals(self, address, name):
        try:
            return self.read(address, len(name) + 1) == name.encode('ascii') + b'\0'
        except RuntimeError:
            return False


def validate_engine_stub_table(engine, names):
    require(engine.relocation_bytes is not None, 'Android stub relocation section missing')
    require(2 <= len(names) <= 4096, 'invalid VM stub order length')
    require(all(isinstance(name, str) and 1 <= len(name) <= 128 and
                name.isascii() and '\0' not in name for name in names),
            'invalid VM stub order names')
    destinations = set()
    pointers = (plain_relative_relocations(engine.relocation_bytes, destinations)
                if engine.relocation_encoding == 'rela'
                else packed_relative_relocations(engine.relocation_bytes, destinations))
    starts = [address for address, target in pointers.items() if engine.string_equals(target, names[0])]
    matches = []
    for address in starts:
        for stride in (8, 16):
            if not all(address + index * stride in pointers and
                       engine.string_equals(pointers[address + index * stride], name)
                       for index, name in enumerate(names)):
                continue
            if stride == 16:
                # StubCodeEntry is {nullptr, name} before snapshot initialization.
                if address < 8 or any(address + index * stride - 8 in destinations or
                        engine.read(address + index * stride - 8, 8) != bytes(8)
                        for index in range(len(names))):
                    continue
                engine.read(address - 8, len(names) * stride)
            else:
                engine.read(address, len(names) * stride)
            matches.append((address, stride))
    # A relative string table stores uint32 offsets from its own base, followed
    # by the complete ordered NUL-terminated names. It has no pointer relocations.
    strings = [name.encode('ascii') + b'\0' for name in names]
    offset = len(names) * 4
    offsets = []
    for string in strings:
        offsets.append(struct.pack('<I', offset))
        offset += len(string)
    encoded = b''.join(offsets + strings)
    writes = sorted(destinations)
    candidates = 0
    for segment in engine.loads:
        # Some linkers put .rodata in the same read/execute load as .text.
        if not segment['p_flags'] & 4 or segment['p_flags'] & 2:
            continue
        start, end = segment['p_offset'], segment['p_offset'] + segment['p_filesz']
        position = engine.data.find(encoded, start, end)
        while position != -1:
            candidates += 1
            require(candidates <= MAX_NAME_TABLE_CANDIDATES, 'excessive VM name table candidates')
            address = segment['p_vaddr'] + position - start
            # AArch64 TLSDESC relocations write two words; overlap includes a
            # relocation beginning before the candidate's first byte.
            index = bisect.bisect_left(writes, max(0, address - 15))
            relocated = index < len(writes) and writes[index] < address + len(encoded)
            if address % 4 == 0 and not relocated and engine.read(address, len(encoded)) == encoded:
                matches.append((address, 4))
            position = engine.data.find(encoded, position + 1, end)
    require(len(matches) == 1, 'no unique Android VM stub order')
    return matches[0][0]


# Register roles and order follow the pinned ARM64 source generators. Offsets
# come from the independently compiled reader, never from an application address.
RUNTIME = [('ldr', 24, 'call_to_runtime_stub'), ('str', 29, 'top_exit_frame_info'),
           ('str', 8, 'exit_through_ffi'), ('str', 5, 'vm_tag'),
           ('ldr', 28, 'write_barrier_mask'), ('ldr', 22, 'object_null'),
           ('ldr', 16, 'heap_base'), ('str', 2, 'vm_tag'),
           ('str', 31, 'exit_through_ffi'), ('str', 31, 'top_exit_frame_info'),
           ('ldr', 27, 'global_object_pool'), ('ldr', 21, 'dispatch_table_array')]
ARRAY = [('ldr', 0, 'top'), ('ldr', 16, 'end'), ('str', 7, 'top'),
         ('ldr', 5, 'AllocateArray'), ('ldr', 30, 'call_to_runtime_entry_point'),
         ('ldr', 16, 'EnsureRememberedAndMarkingDeferred'), ('str', 16, 'vm_tag'),
         ('str', 16, 'vm_tag'), ('ldr', 16, 'saved_stack_limit')]
NATIVE = [('str', 29, 'top_exit_frame_info'), ('str', 10, 'exit_through_ffi'),
          ('str', 9, 'vm_tag'), ('str', 10, 'execution_state'),
          ('ldr', 17, 'enter_safepoint_stub'), ('ldr', 17, 'exit_safepoint_stub'),
          ('str', 10, 'vm_tag'), ('str', 10, 'execution_state'),
          ('str', 31, 'top_exit_frame_info'), ('str', 10, 'exit_through_ffi')]
NATIVE_WRAPPERS = [('CallBootstrapNative', 'bootstrap_native_wrapper_entry_point'),
                   ('CallNoScopeNative', 'no_scope_native_wrapper_entry_point'),
                   ('CallAutoScopeNative', 'auto_scope_native_wrapper_entry_point')]


def contracts(entry_points=False):
    safepoint_roles = {'enter_safepoint_stub': 'enter_safepoint_entry_point',
                       'exit_safepoint_stub': 'exit_safepoint_entry_point'} if entry_points else {}
    result = {'CallToRuntime': RUNTIME, 'AllocateArray': ARRAY,
              'CallNativeThroughSafepoint': [(op, reg, safepoint_roles.get(role, role)) for op, reg, role in NATIVE]}
    for name, role in NATIVE_WRAPPERS:
        result[name] = [('str', 29, 'top_exit_frame_info'), ('str', 6, 'exit_through_ffi'),
                        ('str', 5, 'vm_tag'), ('ldr', 30, role)] + RUNTIME[4:]
    return result


def thread_accesses(words):
    result = []
    for word in words:
        if word & 0x0a000000 == 0x08000000 and (word >> 5) & 31 == 26:
            opcode = word & 0xffc00000
            require(opcode in (0xf9400000, 0xf9000000), 'unsupported Thread access in ABI stub')
            result.append(('ldr' if opcode == 0xf9400000 else 'str', word & 31,
                           ((word >> 10) & 4095) * 8))
    return result


def wrapper_thread_accesses(words):
    # The wrapper copies THR to X7 immediately before loading and calling X30.
    # Accept that single proven alias only within the three native wrappers.
    loads = [i + 1 for i, (move, load, call) in enumerate(zip(words, words[1:], words[2:]))
             if move == 0xaa1a03e7 and load & 0xffc003ff == 0xf94000fe and call == 0xd63f03c0]
    require(len(loads) == 1, 'expected one Thread alias load and call in native wrapper')
    index = loads[0]
    normalized = (words[index] & ~(31 << 5)) | (26 << 5)
    return thread_accesses(words[:index] + [normalized] + words[index + 1:])


def validate_stub_abi(report, app, engine, ranges):
    offsets, stubs = report.get('thread_offsets'), report.get('stub_ranges')
    names = report['vm_stubs']
    require(isinstance(offsets, dict) and 1 <= len(offsets) <= 4096 and
            all(type(v) is int and 0 < v < 1 << 20 and v % 8 == 0 for v in offsets.values()),
            'invalid stub ABI Thread offsets')
    require(offsets.get('vm_tag') == report.get('vm_tag_offset') and
            type(report.get('native_call_state_offset')) is int and report['native_call_state_offset'] == 0,
            'stub ABI report offset disagreement')
    require(isinstance(stubs, list) and len(stubs) == len(names) and
            all(isinstance(s, dict) for s in stubs) and [s.get('name') for s in stubs] == names,
            'invalid ordered stub payload records')
    for stub in stubs:
        start, size = stub.get('start'), stub.get('size')
        require(type(start) is int and type(size) is int and 0 < size <= MAX_STUB_BYTES and
                start % 4 == 0 and size % 4 == 0 and ranges.get(start) == start + size,
                'stub payload disagrees with original native table')
    table = validate_engine_stub_table(engine, names)
    by_name = {s['name']: s for s in stubs}
    checked = 0
    abi_kind = report['abi_kind']
    entry_points = abi_kind == 'arm64_stub_layout_4ab1'
    sequences = contracts(entry_points)
    wrappers = {name for name, _ in NATIVE_WRAPPERS} if entry_points else set()
    for name, sequence in sequences.items():
        require(name in by_name, 'required ABI stub missing: ' + name)
        require(all(role in offsets for _, _, role in sequence), 'required ABI Thread role missing')
        stub = by_name[name]
        words = [v[0] for v in struct.iter_unpack('<I', app.read(stub['start'], stub['size'], executable=True))]
        expected = [(op, reg, offsets[role]) for op, reg, role in sequence]
        accesses = wrapper_thread_accesses(words) if name in wrappers else thread_accesses(words)
        require(accesses == expected, 'Thread ABI sequence mismatch in ' + name)
        checked += len(expected)
        if name == 'CallNativeThroughSafepoint':
            require('safepoint_state' in offsets, 'safepoint role missing')
            # MOVZ X17, #state followed by ADD X17, X26, X17, twice.
            states = [((a >> 5) & 65535) for a, b in zip(words, words[1:])
                      if a & 0xffe0001f == 0xd2800011 and b == 0x8b110351]
            require(states == [offsets['safepoint_state']] * 2,
                    'safepoint ABI address construction mismatch')
            if entry_points:
                calls = [((load >> 10) & 4095) * 8 for load, call in zip(words, words[1:])
                         if load & 0xffc003ff == 0xf9400351 and call == 0xd63f0220]
                require(calls == [offsets['enter_safepoint_entry_point'], offsets['exit_safepoint_entry_point']],
                        'safepoint entry-point load and call mismatch')
    return {'abi_kind': abi_kind, 'engine_stub_table': table,
            'abi_stubs_checked': len(sequences), 'thread_accesses_checked': checked,
            'safepoint_addresses_checked': 2}
