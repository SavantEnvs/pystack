// Known-answer functional test of pystack's core-file analysis, with the expected values of
// upstream's tests/integration/test_core_analyzer.py (test_extract_failure_info_with_segfault,
// _with_singal, test_extract_psinfo, _with_long_name, test_core_analyzer_rejects_incompatible_core_format,
// test_core_analyzer_rejects_malformed_nt_file) over the cores upstream ships in
// tests/integration/corefiles. mayhem/test.sh runs those pytest tests too, against the real extension;
// this binary repeats their known answers as direct KAT probes from a binary under /mayhem, because the
// suite itself runs in the system python3 (see mayhem/test.sh).
// Prints one "PASS <name>" / "FAIL <name>: <why>" line per check; mayhem/test.sh counts them.
#include <cstdio>
#include <cstring>
#include <exception>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>
#include "corefile.h"
#include "elf_common.h"
#include "maps_parser.h"

using namespace pystack;

static int failures = 0;
static void check(const std::string& name, bool ok, const std::string& why = "") {
    if (ok) {
        std::printf("PASS %s\n", name.c_str());
    } else {
        ++failures;
        std::printf("FAIL %s: %s\n", name.c_str(), why.c_str());
    }
}

static std::vector<char> readFile(const std::string& p) {
    std::ifstream f(p, std::ios::binary);
    return std::vector<char>(std::istreambuf_iterator<char>(f), {});
}
static void writeFile(const std::string& p, const std::vector<char>& d) {
    std::ofstream f(p, std::ios::binary);
    f.write(d.data(), (std::streamsize)d.size());
}

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: %s <corefiles dir> <scratch dir>\n", argv[0]);
        return 2;
    }
    const std::string dir = argv[1], tmp = argv[2];
    const std::string segfault = dir + "/segfault.core", signal = dir + "/signal.core",
                      bigname = dir + "/core_with_big_name.core";

    try {
        CoreFileExtractor ex(std::make_shared<CoreFileAnalyzer>(segfault));
        CoreCrashInfo ci = ex.extractFailureInfo();
        check("failure_info_segfault",
              ci.si_signo == 11 && ci.si_errno == 0 && ci.si_code == 1 && ci.sender_pid == 0
                      && ci.sender_uid == 0 && ci.failed_addr == 123456789,
              "unexpected siginfo");
        CorePsInfo ps = ex.extractPSInfo();
        check("psinfo_segfault",
              ps.state == 0 && ps.sname == 82 && ps.zomb == 0 && ps.nice == 0 && ps.flag == 4212480
                      && ps.uid == 0 && ps.gid == 0 && ps.pid == 75639 && ps.ppid == 1
                      && ps.pgrp == 75639 && ps.sid == 1
                      && std::string(ps.fname, strnlen(ps.fname, FNAME_SIZE)) == "a.out"
                      && std::string(ps.psargs, strnlen(ps.psargs, PSARGS_SIZE)) == "./a.out ",
              "unexpected psinfo");
        check("pid_segfault", ex.Pid() == 75639, "pid " + std::to_string(ex.Pid()));
        std::string exe = ex.extractExecutable();
        check("executable_segfault", exe == "./a.out", "executable '" + exe + "'");
        auto mapped = ex.extractMappedFiles();
        bool has_exe = false;
        for (const auto& m : mapped) has_exe |= (m.path == "/src/a.out");
        check("mapped_files_segfault", !mapped.empty() && has_exe,
              std::to_string(mapped.size()) + " mapped files");
        auto maps = parseCoreFileMaps(mapped, ex.MemoryMaps());
        check("parsed_maps_segfault", maps.size() >= mapped.size(),
              std::to_string(maps.size()) + " maps");
    } catch (const std::exception& e) {
        check("segfault_core", false, e.what());
    }

    try {
        CoreFileExtractor ex(std::make_shared<CoreFileAnalyzer>(signal));
        CoreCrashInfo ci = ex.extractFailureInfo();
        check("failure_info_signal",
              ci.si_signo == 7 && ci.si_errno == 0 && ci.si_code == 0 && ci.sender_pid == 1
                      && ci.sender_uid == 0 && ci.failed_addr == 0,
              "unexpected siginfo");
    } catch (const std::exception& e) {
        check("failure_info_signal", false, e.what());
    }

    try {
        CoreFileExtractor ex(std::make_shared<CoreFileAnalyzer>(bigname));
        CorePsInfo ps = ex.extractPSInfo();
        size_t fl = strnlen(ps.fname, FNAME_SIZE), pl = strnlen(ps.psargs, PSARGS_SIZE);
        check("psinfo_long_name", fl == 15 && pl == 79,
              "fname " + std::to_string(fl) + " psargs " + std::to_string(pl));
    } catch (const std::exception& e) {
        check("psinfo_long_name", false, e.what());
    }

    // Incompatible ELF class / byte order must be rejected ("unsupported format").
    const std::vector<char> core = readFile(segfault);
    const int idents[2][2] = {{5, 2}, {4, 1}};  // EI_DATA=big endian, EI_CLASS=ELFCLASS32
    for (const auto& id : idents) {
        std::vector<char> bad = core;
        bad[id[0]] = (char)id[1];
        std::string p = tmp + "/incompatible_" + std::to_string(id[0]) + ".core";
        writeFile(p, bad);
        bool rejected = false;
        std::string what;
        try {
            CoreFileAnalyzer a(p);
        } catch (const std::exception& e) {
            what = e.what();
            rejected = what.find("unsupported format") != std::string::npos;
        }
        check("rejects_incompatible_ident_" + std::to_string(id[0]), rejected, "got '" + what + "'");
    }

    // Malformed NT_FILE note (count field inflated): must not over-read, and must drop the table.
    {
        std::vector<char> bad = core;
        const uint64_t count = (451 - 2 * 8) / (3 * 8);
        std::memcpy(&bad[2148], &count, sizeof(count));
        std::string p = tmp + "/malformed_nt_file.core";
        writeFile(p, bad);
        try {
            CoreFileExtractor ex(std::make_shared<CoreFileAnalyzer>(p));
            auto mapped = ex.extractMappedFiles();
            check("malformed_nt_file", mapped.empty(),
                  std::to_string(mapped.size()) + " mapped files from a malformed table");
        } catch (const std::exception& e) {
            check("malformed_nt_file", true);
        }
    }

    // Not a core at all.
    {
        std::string p = tmp + "/not_a_core";
        writeFile(p, std::vector<char>{'h', 'e', 'l', 'l', 'o'});
        bool threw = false;
        try {
            CoreFileAnalyzer a(p);
        } catch (const std::exception&) {
            threw = true;
        }
        check("rejects_non_elf", threw, "no exception");
    }

    // ELF helpers on a known binary: the analysed core's executable is not shipped, so use the
    // selftest itself (built with a .bss section and a GNU build-id).
    try {
        SectionInfo info;
        bool found = getSectionInfo("/proc/self/exe", ".bss", &info);
        check("bss_section_self", found && info.name == ".bss" && info.size > 0, "no .bss");
        std::string id = getBuildId("/proc/self/exe");
        check("build_id_self", id.size() >= 16, "build id '" + id + "'");
    } catch (const std::exception& e) {
        check("elf_helpers", false, e.what());
    }

    std::printf("SUMMARY failures=%d\n", failures);
    return failures ? 1 : 0;
}
