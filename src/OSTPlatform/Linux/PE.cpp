// HexorTeam Linux Port — Original Linux ELF/PE implementation by HexorTeam.
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/PE.h"

#include <cstring>
#include <elf.h>
#include <fstream>

namespace OSTPlatform::PE {

bool Section::ContainsRva(uint32_t rva) const {
    const uint32_t span = virtualSize ? virtualSize : rawSize;
    return rva >= virtualAddress && rva < virtualAddress + span;
}

Image::Image(const std::filesystem::path& path) : path_(path) {
    std::error_code ec;
    fileSize_ = std::filesystem::file_size(path, ec);
    if (ec || fileSize_ < sizeof(Elf64_Ehdr)) {
        return;
    }

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return;
    }

    Elf64_Ehdr ehdr{};
    in.read(reinterpret_cast<char*>(&ehdr), sizeof(ehdr));
    if (!in || std::memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 || ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        return;
    }

    if (ehdr.e_shoff == 0 || ehdr.e_shnum == 0 ||
        ehdr.e_shoff + static_cast<uint64_t>(ehdr.e_shnum) * ehdr.e_shentsize > fileSize_) {
        return;
    }

    entryPointRva_ = static_cast<uint32_t>(ehdr.e_entry);

    std::vector<Elf64_Shdr> shdrs(ehdr.e_shnum);
    in.seekg(static_cast<std::streamoff>(ehdr.e_shoff), std::ios::beg);
    in.read(reinterpret_cast<char*>(shdrs.data()),
            static_cast<std::streamsize>(ehdr.e_shnum * sizeof(Elf64_Shdr)));
    if (!in) {
        return;
    }

    std::string shstr;
    if (ehdr.e_shstrndx < ehdr.e_shnum) {
        const auto& strSec = shdrs[ehdr.e_shstrndx];
        shstr.resize(strSec.sh_size);
        in.seekg(static_cast<std::streamoff>(strSec.sh_offset), std::ios::beg);
        in.read(shstr.data(), static_cast<std::streamsize>(strSec.sh_size));
    }

    for (const auto& sh : shdrs) {
        Section s{};
        if (sh.sh_name < shstr.size()) {
            s.name = &shstr[sh.sh_name];
        }
        s.virtualAddress = static_cast<uint32_t>(sh.sh_addr);
        s.virtualSize = static_cast<uint32_t>(sh.sh_size);
        s.rawOffset = static_cast<uint32_t>(sh.sh_offset);
        s.rawSize = (sh.sh_type == SHT_NOBITS) ? 0u : static_cast<uint32_t>(sh.sh_size);
        if (sh.sh_flags & SHF_EXECINSTR) s.characteristics |= 0x20000000u;
        if (sh.sh_flags & SHF_WRITE)     s.characteristics |= 0x80000000u;
        sections_.push_back(std::move(s));
    }

    valid_ = true;
}

bool Image::HasSection(std::string_view name) const {
    for (const auto& s : sections_) {
        if (s.name == name) return true;
    }
    return false;
}

const Section* Image::SectionContainingRva(uint32_t rva) const {
    for (const auto& s : sections_) {
        if (s.virtualAddress != 0 && s.ContainsRva(rva)) {
            return &s;
        }
    }
    return nullptr;
}

std::optional<size_t> Image::RvaToOffset(uint32_t rva) const {
    if (const Section* s = SectionContainingRva(rva)) {
        return static_cast<size_t>(s->rawOffset + (rva - s->virtualAddress));
    }
    return std::nullopt;
}

std::optional<uint32_t> Image::RawOffsetToRva(size_t rawOffset) const {
    for (const auto& s : sections_) {
        if (s.virtualAddress != 0 && rawOffset >= s.rawOffset && rawOffset < s.rawOffset + s.rawSize) {
            return static_cast<uint32_t>(s.virtualAddress + (rawOffset - s.rawOffset));
        }
    }
    return std::nullopt;
}

ByteBuffer Image::ReadRawBytes(size_t offset, size_t size) const {
    if (!valid_ || offset >= fileSize_ || size == 0) {
        return ByteBuffer{};
    }
    const size_t avail = static_cast<size_t>(fileSize_ - offset);
    const size_t toRead = size < avail ? size : avail;
    ByteBuffer buf(toRead);
    std::ifstream in(path_, std::ios::binary);
    if (!in) {
        return ByteBuffer{};
    }
    in.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(toRead));
    if (!in) {
        return ByteBuffer{};
    }
    return buf;
}

ByteBuffer Image::ReadAllBytes() const {
    if (!valid_ || fileSize_ == 0) {
        return ByteBuffer{};
    }
    return ReadRawBytes(0, static_cast<size_t>(fileSize_));
}

std::optional<Export> Image::FindExport(std::string_view symbolName) const {
    if (!valid_ || symbolName.empty()) {
        return std::nullopt;
    }
    std::ifstream in(path_, std::ios::binary);
    if (!in) {
        return std::nullopt;
    }
    Elf64_Ehdr ehdr{};
    in.read(reinterpret_cast<char*>(&ehdr), sizeof(ehdr));
    if (!in) {
        return std::nullopt;
    }
    std::vector<Elf64_Shdr> shdrs(ehdr.e_shnum);
    in.seekg(static_cast<std::streamoff>(ehdr.e_shoff), std::ios::beg);
    in.read(reinterpret_cast<char*>(shdrs.data()),
            static_cast<std::streamsize>(ehdr.e_shnum * sizeof(Elf64_Shdr)));
    if (!in) {
        return std::nullopt;
    }
    for (const auto& sh : shdrs) {
        if (sh.sh_type != SHT_DYNSYM || sh.sh_link >= ehdr.e_shnum || sh.sh_entsize < sizeof(Elf64_Sym)) {
            continue;
        }
        const auto& strSec = shdrs[sh.sh_link];
        std::string strs(strSec.sh_size, '\0');
        in.seekg(static_cast<std::streamoff>(strSec.sh_offset), std::ios::beg);
        in.read(strs.data(), static_cast<std::streamsize>(strSec.sh_size));

        const size_t count = sh.sh_size / sh.sh_entsize;
        std::vector<Elf64_Sym> syms(count);
        in.seekg(static_cast<std::streamoff>(sh.sh_offset), std::ios::beg);
        in.read(reinterpret_cast<char*>(syms.data()), static_cast<std::streamsize>(sh.sh_size));
        for (const auto& sym : syms) {
            if (sym.st_value == 0 || sym.st_name >= strs.size()) {
                continue;
            }
            if (symbolName == &strs[sym.st_name]) {
                return Export{static_cast<uint32_t>(sym.st_value), {}};
            }
        }
    }
    return std::nullopt;
}

} // namespace OSTPlatform::PE
