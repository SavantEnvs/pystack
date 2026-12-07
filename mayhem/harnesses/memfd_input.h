// The library's entry points take a FILE NAME and open() it themselves (CoreFileAnalyzer,
// CoreFileProcessManager::create, getSectionInfo, getBuildId), so each input is handed over as an
// anonymous in-memory file at /proc/self/fd/N. Nothing is written to the filesystem and the fd is
// closed after each input.
#pragma once
#include <sys/mman.h>
#include <unistd.h>
#include <cstddef>
#include <cstdint>
#include <string>

struct MemfdInput {
    int fd = -1;
    std::string path;
    MemfdInput(const uint8_t* data, size_t size) {
        fd = memfd_create("fuzz_input", 0);
        if (fd < 0) return;
        size_t off = 0;
        while (off < size) {
            ssize_t n = write(fd, data + off, size - off);
            if (n <= 0) { close(fd); fd = -1; return; }
            off += (size_t)n;
        }
        path = "/proc/self/fd/" + std::to_string(fd);
    }
    ~MemfdInput() { if (fd >= 0) close(fd); }
    bool ok() const { return fd >= 0; }
};
