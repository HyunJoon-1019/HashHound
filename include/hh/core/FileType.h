#pragma once

namespace hh {

enum class FileType { Unknown, PortableExecutable, Elf, Pdf, Zip, SevenZip, Rar, Gzip, Cabinet, OleCompound, Png, Jpeg };

const char* displayName(FileType type) noexcept;
bool isArchive(FileType type) noexcept;
bool isExecutable(FileType type) noexcept;

}  // namespace hh
