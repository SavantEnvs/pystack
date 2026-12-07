// Full Python stack reconstruction from a core, mirroring bindings.cpp
// get_process_threads_for_core (= `pystack core <core> <python>` with --native-all --locals):
// CoreFileProcessManager::create (core + executable ELF analysis, maps, version detection),
// getInterpreterStateAddr (ELF data / symbols / BSS scan / debug offsets), the interpreter list,
// buildThreadsFromInterpreter (thread states, frames, code objects, locals read out of the core's
// memory) and buildNativeThread (libdw unwinding over the core).
// The executable is fixed: the image's own /usr/bin/python3. The seed, python3_sleep.core, is a gcore of
// that interpreter; non-Python cores (upstream's a.out cores) are fuzz_corefile's seeds.
#include <algorithm>
#include <exception>
#include <memory>
#include "interpreter.h"
#include "process.h"
#include "thread_builder.h"
#include "memfd_input.h"

using namespace pystack;

static const char* kExecutable = "/usr/bin/python3";
// StackMethod::AUTO | StackMethod::HEAP in bindings.cpp (ELF_DATA|SYMBOLS|BSS|HEAP|DEBUG_OFFSETS).
static const int kMethodFlags = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 4) | (1 << 5);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    MemfdInput in(data, size);
    if (!in.ok()) return 0;
    try {
        std::shared_ptr<AbstractProcessManager> manager =
                CoreFileProcessManager::create(in.path, kExecutable);
        remote_addr_t head = getInterpreterStateAddr(manager.get(), kMethodFlags);
        std::vector<int> all_tids = getThreadIds(manager);
        while (head) {
            auto next = InterpreterUtils::getNextInterpreter(manager, head);
            try {
                auto threads = buildThreadsFromInterpreter(manager, head, manager->Pid(), true, true);
                for (const auto& t : threads) {
                    all_tids.erase(std::remove(all_tids.begin(), all_tids.end(), t.tid), all_tids.end());
                }
            } catch (const std::exception&) {
            }
            head = next;
        }
        for (int tid : all_tids) {
            try {
                (void)buildNativeThread(manager, manager->Pid(), tid);
            } catch (const std::exception&) {
            }
        }
    } catch (const std::exception&) {
    }
    return 0;
}
