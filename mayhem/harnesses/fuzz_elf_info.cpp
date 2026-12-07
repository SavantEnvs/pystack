// ELF binary lookups pystack runs on the executable and on every library a core names:
// _pystack.get_bss_info -> getSectionInfo(file, ".bss") (section/program-header walk and
// load-address correction) and _pystack.get_build_ids / getBuildId (libdwelf build-id note).
#include <exception>
#include "elf_common.h"
#include "memfd_input.h"

using namespace pystack;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    MemfdInput in(data, size);
    if (!in.ok()) return 0;
    try {
        SectionInfo info;
        (void)getSectionInfo(in.path, ".bss", &info);
        SectionInfo data_info;
        (void)getSectionInfo(in.path, ".PyRuntime", &data_info);
    } catch (const std::exception&) {
    }
    try {
        (void)getBuildId(in.path);
    } catch (const std::exception&) {
    }
    return 0;
}
