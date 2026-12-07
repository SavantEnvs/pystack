// ELF core file analysis, as `pystack core <core>` / _pystack.CoreFileAnalyzer does it
// (bindings.cpp CoreFileAnalyzerWrapper): open the core with libelf/libdw, then extract the
// NT_FILE mapped-file table (corefile.cpp parseNtFileNote), memory maps, pid, executable,
// NT_SIGINFO, NT_PRPSINFO, missing modules and module build-ids, and merge the maps
// (maps_parser.cpp parseCoreFileMaps). Malformed cores are reported with std::exception
// subclasses (CoreAnalyzerError / ElfAnalyzerError / InvalidCoreFile), which the Python layer
// turns into errors; the harness swallows them the same way.
#include <exception>
#include <memory>
#include "corefile.h"
#include "elf_common.h"
#include "maps_parser.h"
#include "memfd_input.h"

using namespace pystack;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    MemfdInput in(data, size);
    if (!in.ok()) return 0;
    try {
        auto analyzer = std::make_shared<CoreFileAnalyzer>(in.path);
        CoreFileExtractor ex(analyzer);
        auto mapped = ex.extractMappedFiles();
        auto mem = ex.MemoryMaps();
        try { parseCoreFileMaps(mapped, mem); } catch (const std::exception&) {}
        (void)ex.Pid();
        try { (void)ex.extractExecutable(); } catch (const std::exception&) {}
        try { (void)ex.extractFailureInfo(); } catch (const std::exception&) {}
        try { (void)ex.extractPSInfo(); } catch (const std::exception&) {}
        try { (void)ex.missingModules(); } catch (const std::exception&) {}
        try {
            for (const auto& mod : ex.ModuleInformation()) (void)mod.buildid;
        } catch (const std::exception&) {}
    } catch (const std::exception&) {
    }
    return 0;
}
