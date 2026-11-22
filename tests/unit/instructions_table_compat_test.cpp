#include "InstructionsTableCompat.h"
#include "DartThreadInfo.h"
#include <stdexcept>

namespace {
void Require(bool condition)
{
    if (!condition) throw std::runtime_error("SDK compatibility check failed");
}

struct Raw {
    mutable int calls = 0;
    dart::ArrayPtr code_objects() const { ++calls; return {}; }
};

struct Pointer {
    Raw* value;
    Raw* untag() const { return value; }
};

struct Data { uint32_t first_entry_with_code; };

struct Legacy {
    Raw* raw;
    const Data* data;
    Pointer ptr() const { return {raw}; }
    const Data* rodata() const { return data; }
private:
    dart::ArrayPtr code_objects() const;
};

struct Modern {
    mutable int calls = 0;
    dart::ArrayPtr code_objects() const { ++calls; return {}; }
    intptr_t FirstEntryWithCode() const { return 17; }
};
}

int main()
{
    Raw raw;
    Data data{9};
    const Legacy legacy{&raw, &data};
    const Modern modern;
    SnapshotSdk::CodeObjects(legacy);
    SnapshotSdk::CodeObjects(modern);
    Require(raw.calls == 1 && modern.calls == 1);
    Require(SnapshotSdk::FirstEntryWithCode(legacy) == 9);
    Require(SnapshotSdk::FirstEntryWithCode(modern) == 17);
    const Legacy missing{&raw, nullptr};
    bool rejected = false;
    try { SnapshotSdk::FirstEntryWithCode(missing); }
    catch (const std::runtime_error&) { rejected = true; }
    Require(rejected);
#if defined(BLUTTER_SHOREBIRD_7BE3)
    Require(TargetThreadOffset(dart::Thread::bootstrap_native_wrapper_entry_point_offset()) == 0x2a0);
    Require(TargetThreadOffset(dart::Thread::vm_tag_offset()) == 0x7c8);
    Require(TargetThreadOffset(dart::Thread::execution_state_offset()) == 0x818);
    Require(TargetThreadOffset(dart::Thread::safepoint_state_offset()) == 0x820);
    Require(TargetThreadOffset(dart::Thread::api_top_scope_offset()) == 0x830);
    Require(TargetNativeCallStateOffset() == 0x850);
#elif defined(BLUTTER_SHOREBIRD_C67C)
    Require(TargetThreadOffset(dart::Thread::bootstrap_native_wrapper_entry_point_offset()) == 0x290);
    Require(TargetThreadOffset(dart::Thread::vm_tag_offset()) == 0x798);
    Require(TargetThreadOffset(dart::Thread::execution_state_offset()) == 0x7e8);
    Require(TargetThreadOffset(dart::Thread::safepoint_state_offset()) == 0x7f0);
    Require(TargetThreadOffset(dart::Thread::api_top_scope_offset()) == 0x800);
    Require(TargetNativeCallStateOffset() == 0x820);
#elif defined(BLUTTER_SHOREBIRD_4503)
    Require(TargetThreadOffset(dart::Thread::vm_tag_offset()) == 0x7a8);
    Require(TargetThreadOffset(dart::Thread::execution_state_offset()) == 0x7f8);
    Require(TargetThreadOffset(dart::Thread::safepoint_state_offset()) == 0x800);
    Require(TargetThreadOffset(dart::Thread::api_top_scope_offset()) == 0x810);
    Require(TargetNativeCallStateOffset() == 0x830);
#endif
}
