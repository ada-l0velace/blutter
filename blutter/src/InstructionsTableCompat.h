#pragma once
#include <stdexcept>
#include <vm/object.h>

namespace SnapshotSdk {

template <typename Table>
dart::ArrayPtr CodeObjects(const Table& table)
{
    if constexpr (requires { table.code_objects(); }) {
        return table.code_objects();
    } else {
        return table.ptr().untag()->code_objects();
    }
}

template <typename Table>
intptr_t FirstEntryWithCode(const Table& table)
{
    if constexpr (requires { table.FirstEntryWithCode(); }) {
        return table.FirstEntryWithCode();
    } else {
        const auto* data = table.rodata();
        if (!data) throw std::runtime_error("Missing instructions table data");
        return data->first_entry_with_code;
    }
}

}
