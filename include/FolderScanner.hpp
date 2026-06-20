#pragma once
#include <filesystem>
#include <vector>
#include <string>

namespace pfe {

class FolderScanner {
public:
    static void scan(const std::filesystem::path& root_path,
                     std::vector<std::filesystem::path>& files,
                     std::vector<std::filesystem::path>& dirs);

    static void write_metadata(const std::filesystem::path& metadata_path,
                               const std::filesystem::path& root_path,
                               const std::vector<std::filesystem::path>& files,
                               const std::vector<std::filesystem::path>& dirs);

    static void read_metadata(const std::filesystem::path& metadata_path,
                              std::vector<std::string>& files,
                              std::vector<std::string>& dirs);
};

}
